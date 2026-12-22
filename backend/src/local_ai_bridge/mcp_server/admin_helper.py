import base64
import codecs
import contextlib
import ctypes
import json
import locale
import os
import re
import secrets
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape

import pywintypes
import win32api
import win32con
import win32crypt
import win32event
import win32file
import win32job
import win32pipe
import win32process
import win32security
import winerror
from win32com.shell import shell, shellcon

SYSTEM = Path(win32api.GetSystemDirectory())
TASK_NAME = "LocalAIBridgeAdminHelper"
TASK_ARG_FLAG = "--admin-helper-task"
INSTALL_TASK_FLAG = "--install-admin-task"
HANDOFF_FILE = "admin-helper.dpapi"
PIPE_NAME_RE = re.compile(r"^\\\\\.\\pipe\\lab-admin-[0-9a-f]{32}$")
# Allow only local/AD domain user SIDs (S-1-5-21-...) and Entra ID user SIDs (S-1-12-1-...).
USER_SID_RE = re.compile(r"^S-1-(?:5-21|12-1)-(?:\d+-){3}\d+$")
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
MAX_STREAM = 32768
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
FILE_WRITE_DATA = 0x0002
FILE_APPEND_DATA = 0x0004
FILE_DELETE_CHILD = 0x0040
WRITE_MASK = (
    win32con.GENERIC_ALL
    | win32con.GENERIC_WRITE
    | win32con.WRITE_DAC
    | win32con.WRITE_OWNER
    | win32con.DELETE
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_DELETE_CHILD
)

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.GetNamedPipeClientProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
_kernel32.GetNamedPipeClientProcessId.restype = ctypes.c_int
_kernel32.QueryFullProcessImageNameW.argtypes = [
    ctypes.c_void_p,
    ctypes.c_ulong,
    ctypes.c_wchar_p,
    ctypes.POINTER(ctypes.c_ulong),
]
_kernel32.QueryFullProcessImageNameW.restype = ctypes.c_int


def clean_env() -> dict[str, str]:
    keep = {
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "PATH",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "LOCALAPPDATA",
        "APPDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMDATA",
        "TEMP",
        "TMP",
        "USERNAME",
        "PROCESSOR_ARCHITECTURE",
    }
    return {k: v for k, v in os.environ.items() if k.upper() in keep}


def run_powershell_process(
    folder: Path, command: str, *, timeout: int = 30, allow_admin: bool = False
) -> dict:
    if not allow_admin and shell.IsUserAnAdmin():
        raise PermissionError
    if "\0" in command:
        raise ValueError("Null byte not allowed in command")
    argv = [
        SYSTEM / "WindowsPowerShell/v1.0/powershell.exe",
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "-",
    ]
    encoded = base64.b64encode(command.encode("utf-8")).decode("ascii")
    b64 = f"'{encoded}'"
    bootstrap = (
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8\n"
        f"Invoke-Expression ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String({b64})))\n"
        "if (-not $?) { exit $(if ($LASTEXITCODE) { $LASTEXITCODE } else { 1 }) }\n"
        "if ($LASTEXITCODE) { exit $LASTEXITCODE }\n"
    ).encode("ascii")
    return run_process(argv, folder, env=clean_env(), stdin=bootstrap, timeout=timeout)


def run_process(
    argv: list, folder: Path, *, env: dict[str, str], stdin: bytes = b"", timeout: int = 30
) -> dict:
    """Run one program in a job that ends with it, and return its bounded output."""
    job = win32job.CreateJobObject(None, "LAB-" + secrets.token_hex(24))
    info = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
    info["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, info)
    out_buf = bytearray()
    err_buf = bytearray()

    def collect(pipe, buf: bytearray):
        while chunk := pipe.read(8192):
            if len(buf) < MAX_STREAM + 1:
                buf.extend(chunk[: MAX_STREAM + 1 - len(buf)])

    out_thread: threading.Thread | None = None
    err_thread: threading.Thread | None = None
    with subprocess.Popen(
        argv,
        cwd=folder,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        creationflags=subprocess.CREATE_NO_WINDOW,
    ) as proc:
        timed_out = False
        try:
            handle = win32api.OpenProcess(0x0101, False, proc.pid)
            try:
                win32job.AssignProcessToJobObject(job, handle)
            finally:
                handle.Close()
            out_thread = threading.Thread(target=collect, args=(proc.stdout, out_buf), daemon=True)
            err_thread = threading.Thread(target=collect, args=(proc.stderr, err_buf), daemon=True)
            out_thread.start()
            err_thread.start()
            # A program that needs no input may already have finished and closed its end.
            with contextlib.suppress(OSError):
                proc.stdin.write(stdin)
                proc.stdin.close()
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
        finally:
            job.Close()
            if proc.poll() is None:
                proc.kill()
        if out_thread is not None:
            out_thread.join(3)
        if err_thread is not None:
            err_thread.join(3)

    stdout_text = out_buf[:MAX_STREAM].decode("utf-8", errors="replace")
    stderr_text = err_buf[:MAX_STREAM].decode("utf-8", errors="replace")
    if stdout_text and stderr_text:
        combined = stdout_text.rstrip("\r\n") + "\n" + stderr_text
    else:
        combined = stdout_text or stderr_text
    return {
        "exit_code": proc.returncode,
        "timed_out": timed_out,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "output": combined,
        "truncated": len(out_buf) > MAX_STREAM or len(err_buf) > MAX_STREAM,
    }


def _current_user_sid():
    token_handle = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(), win32con.TOKEN_QUERY
    )
    try:
        return win32security.GetTokenInformation(token_handle, win32security.TokenUser)[0]
    finally:
        token_handle.Close()


def _current_user_sid_str() -> str:
    return win32security.ConvertSidToStringSid(_current_user_sid())


def _validate_user_sid(user_sid: str) -> str:
    candidate = user_sid.strip()
    if not USER_SID_RE.fullmatch(candidate):
        raise ValueError("Invalid Windows user SID")
    sid_obj = win32security.ConvertStringSidToSid(candidate)
    canonical = win32security.ConvertSidToStringSid(sid_obj)
    if canonical != candidate:
        raise ValueError("Invalid Windows user SID")
    return canonical


def _pipe_client_pid(pipe) -> int:
    pid = ctypes.c_ulong(0)
    if not _kernel32.GetNamedPipeClientProcessId(ctypes.c_void_p(int(pipe)), ctypes.byref(pid)):
        err = ctypes.get_last_error()
        raise pywintypes.error(err, "GetNamedPipeClientProcessId", "Failed to read client PID")
    return int(pid.value)


def _process_image_path(pid: int) -> Path:
    handle = win32api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    try:
        size = ctypes.c_ulong(32768)
        buf = ctypes.create_unicode_buffer(size.value)
        if not _kernel32.QueryFullProcessImageNameW(
            ctypes.c_void_p(int(handle)), 0, buf, ctypes.byref(size)
        ):
            err = ctypes.get_last_error()
            raise pywintypes.error(err, "QueryFullProcessImageNameW", "Failed to read image path")
        return Path(buf.value).resolve()
    finally:
        handle.Close()


def _non_admin_writable(target: Path, stop_at: Path | None = None, *, extra_user_sid=None) -> bool:
    untrusted_sids = [
        win32security.CreateWellKnownSid(win32security.WinWorldSid),
        win32security.CreateWellKnownSid(win32security.WinBuiltinUsersSid),
        win32security.CreateWellKnownSid(win32security.WinAuthenticatedUserSid),
    ]
    user_sid = extra_user_sid or (_current_user_sid() if not shell.IsUserAnAdmin() else None)
    if user_sid is not None and user_sid not in untrusted_sids:
        untrusted_sids.append(user_sid)
    paths: list[Path] = []
    current = target
    while True:
        paths.append(current)
        if stop_at is not None and current == stop_at:
            break
        if current.parent == current:
            break
        if stop_at is None and len(paths) >= 2:
            break
        current = current.parent
    info_flags = win32security.DACL_SECURITY_INFORMATION
    if user_sid is not None:
        info_flags |= win32security.OWNER_SECURITY_INFORMATION
    for path in paths:
        sd = win32security.GetFileSecurity(str(path), info_flags)
        if user_sid is not None and sd.GetSecurityDescriptorOwner() == user_sid:
            return True
        dacl = sd.GetSecurityDescriptorDacl()
        if dacl is None:
            return True
        for i in range(dacl.GetAceCount()):
            ace_type, ace_flags = dacl.GetAce(i)[0]
            mask, sid = dacl.GetAce(i)[1], dacl.GetAce(i)[2]
            if (
                ace_type == win32security.ACCESS_ALLOWED_ACE_TYPE
                and not (ace_flags & win32security.INHERIT_ONLY_ACE)
                and sid in untrusted_sids
                and (mask & WRITE_MASK)
            ):
                return True
    return False


def task_eligibility() -> tuple[bool, Path, str | None]:
    exe = Path(sys.executable).resolve()
    if not getattr(sys, "frozen", False):
        return (
            False,
            exe,
            "Scheduled Task UAC mode requires an installed Program Files build, not a source venv.",
        )
    roots = [
        Path(os.environ[k]).resolve()
        for k in ("ProgramFiles", "ProgramFiles(x86)")
        if os.environ.get(k)
    ]
    matched_root = next((root for root in roots if exe.is_relative_to(root)), None)
    if matched_root is None:
        return (
            False,
            exe,
            "Portable or user-folder builds cannot safely use a Highest-privilege Scheduled Task. "
            "Install Local AI Bridge under Program Files or use Portable / Session mode.",
        )
    try:
        user_sid = _current_user_sid()
        internal_dir = exe.parent / "_internal"
        if _non_admin_writable(exe, matched_root, extra_user_sid=user_sid) or (
            internal_dir.is_dir()
            and _non_admin_writable(internal_dir, matched_root, extra_user_sid=user_sid)
        ):
            return (
                False,
                exe,
                "Executable directory allows non-admin writes; refusing Highest-privilege task.",
            )
    except pywintypes.error, OSError:
        return False, exe, "Unable to verify executable permissions for Scheduled Task."
    return True, exe, None


def _parse_task_data_dir(args_text: str) -> Path | None:
    text = args_text.strip()
    if not text.startswith(TASK_ARG_FLAG):
        return None
    rest = text[len(TASK_ARG_FLAG) :]
    if not rest or not rest[0].isspace():
        return None
    arg = rest.strip()
    if arg.startswith('"') and arg.endswith('"') and len(arg) >= 2:
        arg = arg[1:-1]
    elif any(ch.isspace() for ch in arg):
        return None
    if not arg or '"' in arg:
        return None
    parsed = Path(arg)
    if not parsed.is_absolute():
        return None
    return parsed.resolve()


def _decode_task_xml(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig")
    if b"\x00" in raw[:64]:
        enc = "utf-16-be" if raw.startswith(b"\x00") else "utf-16-le"
        return raw.decode(enc)
    header_match = re.search(rb'encoding=["\']([^"\']+)["\']', raw[:128])
    if header_match:
        declared = header_match.group(1).decode("ascii", errors="ignore").strip()
        try:
            canonical = codecs.lookup(declared).name
        except LookupError:
            canonical = ""
        # Windows schtasks.exe /Query /XML emits single-byte bytes that still declare
        # encoding="UTF-16"; ignore UTF-16/UTF-32 headers when no BOM or NUL bytes exist.
        if canonical and not canonical.startswith(("utf-16", "utf-32")):
            try:
                return raw.decode(declared)
            except LookupError, UnicodeDecodeError:
                pass
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    preferred = locale.getpreferredencoding(False)
    if preferred:
        try:
            preferred_name = codecs.lookup(preferred).name
        except LookupError:
            preferred_name = ""
        if preferred_name and preferred_name != "utf-8":
            try:
                return raw.decode(preferred)
            except LookupError, UnicodeDecodeError:
                pass
    return raw.decode("cp1252", errors="replace")


def task_matches(raw_xml: bytes, exe: Path, data_dir: Path | None = None) -> bool:
    """Accept only a task that runs this build, for this data folder and this Windows user."""
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    try:
        root = ET.fromstring(_decode_task_xml(raw_xml))
        command = (root.findtext(".//t:Exec/t:Command", "", ns)).strip().strip('"')
        arguments = root.findtext(".//t:Exec/t:Arguments", "", ns)
        user_sid = root.findtext(".//t:Principals/t:Principal/t:UserId", "", ns).strip()
        if not command or Path(command).resolve() != exe:
            return False
        task_dir = _parse_task_data_dir(arguments)
        if task_dir is None or (data_dir is not None and task_dir != data_dir.resolve()):
            return False
        return user_sid.upper() == _current_user_sid_str().upper()
    except ET.ParseError, OSError, ValueError:
        return False


def query_scheduled_task(data_dir: Path | None = None, *, timeout: float = 5) -> dict:
    eligible, exe, reason = task_eligibility()
    registered = False
    try:
        result = subprocess.run(
            [str(SYSTEM / "schtasks.exe"), "/Query", "/TN", TASK_NAME, "/XML"],
            capture_output=True,
            text=False,
            creationflags=subprocess.CREATE_NO_WINDOW,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        reason = reason or "Timed out querying Scheduled Task."
    else:
        registered = result.returncode == 0 and task_matches(result.stdout, exe, data_dir)
    return {
        "task_registered": registered,
        "task_eligible": eligible,
        "executable_path": str(exe),
        "reason": reason,
    }


def _admin_security_attributes():
    admin_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
    system_sid = win32security.CreateWellKnownSid(win32security.WinLocalSystemSid)
    dacl = win32security.ACL()
    inherit_flags = win32con.OBJECT_INHERIT_ACE | win32con.CONTAINER_INHERIT_ACE
    dacl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION, inherit_flags, win32con.GENERIC_ALL, admin_sid
    )
    dacl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION, inherit_flags, win32con.GENERIC_ALL, system_sid
    )
    sd = win32security.SECURITY_DESCRIPTOR()
    sd.SetSecurityDescriptorDacl(1, dacl, 0)
    sd.SetSecurityDescriptorControl(
        win32security.SE_DACL_PROTECTED, win32security.SE_DACL_PROTECTED
    )
    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    return sa


def _build_task_xml(exe: Path, data_dir: Path, user_sid: str) -> str:
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="Author">
      <UserId>{user_sid}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <AllowHardTerminate>true</AllowHardTerminate>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(str(exe))}</Command>
      <Arguments>{TASK_ARG_FLAG} "{escape(str(data_dir))}"</Arguments>
    </Exec>
  </Actions>
</Task>"""


def _run_elevated_binary(exe: Path, args: list[str], cwd: Path) -> int:
    info = shell.ShellExecuteEx(
        fMask=shellcon.SEE_MASK_NOCLOSEPROCESS | shellcon.SEE_MASK_FLAG_NO_UI,
        lpVerb="runas",
        lpFile=str(exe),
        lpParameters=subprocess.list2cmdline(args),
        lpDirectory=str(cwd),
        nShow=win32con.SW_HIDE,
    )
    handle = info["hProcess"]
    try:
        if win32event.WaitForSingleObject(handle, 20000) != win32event.WAIT_OBJECT_0:
            raise TimeoutError("Timed out waiting for UAC task action")
        return win32process.GetExitCodeProcess(handle)
    finally:
        handle.Close()


def _run_elevated_schtasks(args: list[str]) -> int:
    if shell.IsUserAnAdmin():
        proc = subprocess.run(
            [str(SYSTEM / "schtasks.exe"), *args],
            creationflags=subprocess.CREATE_NO_WINDOW,
            check=False,
        )
        return proc.returncode
    return _run_elevated_binary(SYSTEM / "schtasks.exe", args, SYSTEM)


def _install_task_elevated(data_dir: Path, user_sid: str | None = None) -> int:
    if not shell.IsUserAnAdmin():
        return 1
    eligible, exe, _ = task_eligibility()
    if not eligible or not data_dir.is_absolute():
        return 1
    if user_sid is None:
        target_sid = _current_user_sid_str()
    else:
        try:
            target_sid = _validate_user_sid(user_sid)
        except ValueError, pywintypes.error:
            return 1
    data_dir = data_dir.resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    xml = _build_task_xml(exe, data_dir, target_sid)
    sa = _admin_security_attributes()
    temp_dir = SYSTEM.parent / "Temp" / f"lab-task-{secrets.token_hex(16)}"
    xml_path = temp_dir / "lab-admin-task.xml"
    win32file.CreateDirectory(str(temp_dir), sa)
    try:
        handle = win32file.CreateFile(
            str(xml_path),
            win32con.GENERIC_WRITE,
            0,
            sa,
            win32con.CREATE_NEW,
            win32con.FILE_ATTRIBUTE_NORMAL,
            None,
        )
        try:
            win32file.WriteFile(handle, xml.encode("utf-16"))
        finally:
            handle.Close()
        proc = subprocess.run(
            [
                str(SYSTEM / "schtasks.exe"),
                "/Create",
                "/F",
                "/TN",
                TASK_NAME,
                "/XML",
                str(xml_path),
            ],
            creationflags=subprocess.CREATE_NO_WINDOW,
            check=False,
        )
        return proc.returncode
    finally:
        with contextlib.suppress(OSError):
            xml_path.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            temp_dir.rmdir()


def install_scheduled_task(data_dir: Path) -> dict:
    eligible, exe, reason = task_eligibility()
    if not eligible:
        raise PermissionError(reason or "Ineligible executable location for Scheduled Task")
    data_dir = data_dir.resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    user_sid = _current_user_sid_str()
    if shell.IsUserAnAdmin():
        code = _install_task_elevated(data_dir, user_sid)
    else:
        code = _run_elevated_binary(exe, [INSTALL_TASK_FLAG, str(data_dir), user_sid], exe.parent)
    if code != 0:
        raise RuntimeError(f"Scheduled task installation failed with code {code}")
    return query_scheduled_task(data_dir)


def uninstall_scheduled_task(data_dir: Path | None = None) -> dict:
    code = _run_elevated_schtasks(["/Delete", "/F", "/TN", TASK_NAME])
    if code != 0:
        raise RuntimeError(f"schtasks /Delete failed with code {code}")
    return query_scheduled_task(data_dir)


def write_handoff(data_dir: Path) -> tuple[str, str]:
    data_dir.mkdir(parents=True, exist_ok=True)
    pipe_name = r"\\.\pipe\lab-admin-" + secrets.token_hex(16)
    token = secrets.token_urlsafe(32)
    payload = json.dumps({"pipe": pipe_name, "token": token, "parent_pid": os.getpid()}).encode()
    protected = win32crypt.CryptProtectData(
        payload, "Local AI Bridge Admin Helper", None, None, None, 1
    )
    (data_dir / HANDOFF_FILE).write_bytes(protected)
    return pipe_name, token


def read_handoff(data_dir: Path) -> dict:
    raw = (data_dir / HANDOFF_FILE).read_bytes()
    _, plain = win32crypt.CryptUnprotectData(raw, None, None, None, 1)
    return json.loads(plain.decode())


def _pipe_security_attributes():
    user_sid = _current_user_sid()
    admin_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
    dacl = win32security.ACL()
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, win32con.GENERIC_ALL, user_sid)
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, win32con.GENERIC_ALL, admin_sid)
    sd = win32security.SECURITY_DESCRIPTOR()
    sd.SetSecurityDescriptorDacl(1, dacl, 0)
    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    return sa


_TRANSIENT_PIPE_ERRORS = (109, 232, 233)


def _read_pipe_line(pipe) -> bytes:
    buf = bytearray()
    while len(buf) < 262144:
        overlapped = pywintypes.OVERLAPPED()
        overlapped.hEvent = win32event.CreateEvent(None, True, False, None)
        try:
            rc, chunk = win32file.ReadFile(pipe, 4096, overlapped)
            if rc == winerror.ERROR_IO_PENDING:
                n = win32file.GetOverlappedResult(pipe, overlapped, True)
                data = bytes(chunk[:n])
            else:
                data = bytes(chunk)
        except pywintypes.error as exc:
            if exc.winerror in _TRANSIENT_PIPE_ERRORS:
                break
            raise
        finally:
            win32api.CloseHandle(overlapped.hEvent)
        if not data:
            break
        buf.extend(data)
        if b"\n" in buf:
            break
    return bytes(buf).split(b"\n", 1)[0]


def _write_pipe(pipe, data: bytes) -> None:
    overlapped = pywintypes.OVERLAPPED()
    overlapped.hEvent = win32event.CreateEvent(None, True, False, None)
    try:
        rc, _ = win32file.WriteFile(pipe, data, overlapped)
        if rc == winerror.ERROR_IO_PENDING:
            win32file.GetOverlappedResult(pipe, overlapped, True)
    finally:
        win32api.CloseHandle(overlapped.hEvent)


def serve_pipe(data_dir: Path, *, require_trusted_client: bool = False) -> int:
    """Run the elevated helper. Refuses to start without administrator rights."""
    if not shell.IsUserAnAdmin():
        return 1
    if not require_trusted_client:
        return serve_handoff(data_dir)
    eligible, exe, _ = task_eligibility()
    return serve_handoff(data_dir, exe) if eligible else 1


def serve_handoff(data_dir: Path, trusted_exe: Path | None = None) -> int:
    """Answer the process that wrote the handoff file until it exits or asks to shut down."""
    handoff = read_handoff(data_dir)
    with contextlib.suppress(OSError):
        (data_dir / HANDOFF_FILE).unlink(missing_ok=True)
    pipe_name = handoff.get("pipe")
    token = handoff.get("token")
    parent_pid = int(handoff["parent_pid"])
    if (
        not isinstance(pipe_name, str)
        or not PIPE_NAME_RE.fullmatch(pipe_name)
        or not isinstance(token, str)
        or len(token) < 32
    ):
        return 1
    if trusted_exe is not None:
        try:
            if _process_image_path(parent_pid) != trusted_exe:
                return 1
        except pywintypes.error, OSError, ValueError:
            return 1
    stop = threading.Event()

    def watch_parent():
        try:
            proc = win32api.OpenProcess(win32con.SYNCHRONIZE, False, parent_pid)
            try:
                while not stop.is_set():
                    if win32event.WaitForSingleObject(proc, 1000) == win32event.WAIT_OBJECT_0:
                        stop.set()
                        break
            finally:
                proc.Close()
        except pywintypes.error:
            stop.set()

    threading.Thread(target=watch_parent, daemon=True).start()
    sa = _pipe_security_attributes()
    first_instance = True
    while not stop.is_set():
        open_mode = win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED
        if first_instance:
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE
            first_instance = False
        pipe = win32pipe.CreateNamedPipe(
            pipe_name,
            open_mode,
            win32pipe.PIPE_TYPE_BYTE
            | win32pipe.PIPE_READMODE_BYTE
            | win32pipe.PIPE_WAIT
            | win32pipe.PIPE_REJECT_REMOTE_CLIENTS,
            4,
            65536,
            65536,
            0,
            sa,
        )
        try:
            overlapped = pywintypes.OVERLAPPED()
            overlapped.hEvent = win32event.CreateEvent(None, True, False, None)
            connected = False
            pending_io = False
            try:
                try:
                    rc = win32pipe.ConnectNamedPipe(pipe, overlapped)
                except pywintypes.error as exc:
                    if exc.winerror == 535:
                        connected = True
                    else:
                        raise
                else:
                    if rc == 0 or rc == 535:
                        connected = True
                    elif rc == winerror.ERROR_IO_PENDING:
                        pending_io = True
                        while not stop.is_set():
                            wait_rc = win32event.WaitForSingleObject(overlapped.hEvent, 250)
                            if wait_rc == win32event.WAIT_OBJECT_0:
                                win32file.GetOverlappedResult(pipe, overlapped, False)
                                pending_io = False
                                connected = True
                                break
            finally:
                if pending_io:
                    with contextlib.suppress(pywintypes.error):
                        win32file.CancelIo(pipe)
                    with contextlib.suppress(pywintypes.error):
                        win32file.GetOverlappedResult(pipe, overlapped, True)
                win32api.CloseHandle(overlapped.hEvent)

            if not connected or stop.is_set():
                continue

            try:
                client_pid = _pipe_client_pid(pipe)
                authorized_client = client_pid == parent_pid
                if authorized_client and trusted_exe is not None:
                    authorized_client = _process_image_path(client_pid) == trusted_exe
            except pywintypes.error, OSError, ValueError:
                authorized_client = False
            if not authorized_client:
                continue

            raw = _read_pipe_line(pipe)
            if not raw:
                continue
            try:
                req = json.loads(raw.decode("utf-8"))
                if not secrets.compare_digest(str(req.get("token", "")), token):
                    reply = {"error": "Unauthorized"}
                elif req.get("action") == "ping":
                    reply = {"ok": True, "admin": True}
                elif req.get("action") == "shutdown":
                    reply = {"ok": True}
                    stop.set()
                elif req.get("action") == "exec":
                    cwd_path = Path(req["cwd"])
                    if str(cwd_path).startswith("\\\\") or not cwd_path.is_dir():
                        reply = {"error": "Invalid working directory"}
                    else:
                        timeout_sec = max(1, min(300, int(req.get("timeout", 60))))
                        reply = run_powershell_process(
                            cwd_path,
                            req["command"],
                            timeout=timeout_sec,
                            allow_admin=True,
                        )
                else:
                    reply = {"error": "Unknown action"}
            except Exception as exc:
                reply = {"error": str(exc)}
            with contextlib.suppress(pywintypes.error):
                _write_pipe(pipe, (json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8"))
                win32file.FlushFileBuffers(pipe)
        except pywintypes.error as exc:
            if exc.winerror in _TRANSIENT_PIPE_ERRORS:
                continue
            raise
        finally:
            with contextlib.suppress(pywintypes.error):
                win32pipe.DisconnectNamedPipe(pipe)
            pipe.Close()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        return 2
    if args[0] == "--task":
        if len(args) < 2:
            return 2
        return serve_pipe(Path(args[1]), require_trusted_client=True)
    if args[0] == INSTALL_TASK_FLAG:
        if len(args) not in (2, 3):
            return 2
        return _install_task_elevated(Path(args[1]), args[2] if len(args) == 3 else None)
    return serve_pipe(Path(args[0]))


if __name__ == "__main__":
    raise SystemExit(main())
