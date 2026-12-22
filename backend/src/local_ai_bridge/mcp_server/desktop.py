import contextlib
import json
import socket
import subprocess
import sys
import threading
import time
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

import pywintypes
import win32con
import win32file
import win32pipe
from win32com.shell import shell, shellcon

from .admin_helper import (
    HANDOFF_FILE,
    SYSTEM,
    TASK_NAME,
    clean_env,
    install_scheduled_task,
    query_scheduled_task,
    run_powershell_process,
    uninstall_scheduled_task,
    write_handoff,
)
from .cli_policy import read_only_git
from .git_read import run_git

ADMIN = {
    "check_windows_image": "Dism.exe /Online /Cleanup-Image /CheckHealth",
    "verify_system_files": "sfc.exe /verifyonly",
    "flush_dns": "ipconfig.exe /flushdns",
}


class AdminBridge:
    def __init__(self):
        self.lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._running = False
        self.pipe_name: str | None = None
        self.token: str | None = None
        self.process = None

    def _call_pipe(self, payload: dict) -> dict:
        if not self.pipe_name or not self.token:
            raise RuntimeError("Elevated helper not started")
        handle = None
        for _ in range(25):
            try:
                handle = win32file.CreateFile(
                    self.pipe_name,
                    win32con.GENERIC_READ | win32con.GENERIC_WRITE,
                    0,
                    None,
                    win32con.OPEN_EXISTING,
                    0,
                    None,
                )
                break
            except pywintypes.error as exc:
                if exc.winerror in (2, 231):
                    with contextlib.suppress(pywintypes.error):
                        win32pipe.WaitNamedPipe(self.pipe_name, 200)
                    time.sleep(0.02)
                    continue
                raise
        if handle is None:
            raise RuntimeError("Admin helper pipe busy")
        try:
            body = (
                json.dumps({**payload, "token": self.token}, ensure_ascii=False).encode("utf-8")
                + b"\n"
            )
            win32file.WriteFile(handle, body)
            buf = bytearray()
            while len(buf) < 1024 * 1024:
                _, chunk = win32file.ReadFile(handle, 4096)
                if not chunk:
                    break
                buf.extend(chunk)
                if b"\n" in buf:
                    break
            return json.loads(bytes(buf).split(b"\n", 1)[0].decode("utf-8"))
        finally:
            handle.Close()

    def is_alive(self) -> bool:
        if not self.lock.acquire(blocking=False):
            with self._state_lock:
                return self._running
        try:
            if not self.pipe_name or not self.token:
                return False
            try:
                reply = self._call_pipe({"action": "ping"})
                ok = bool(reply.get("ok"))
                if ok:
                    with self._state_lock:
                        self._running = True
                else:
                    self._reset()
                return ok
            except pywintypes.error, OSError, ValueError, RuntimeError:
                self._reset()
                return False
        finally:
            self.lock.release()

    def _reset(self):
        with self._state_lock:
            self._running = False
        self.pipe_name = None
        self.token = None
        if self.process is not None:
            with contextlib.suppress(pywintypes.error):
                self.process.Close()
            self.process = None

    def _spawn_portable(self, data_dir: Path):
        if getattr(sys, "frozen", False):
            exe = str(Path(sys.executable).resolve())
            params = subprocess.list2cmdline(["--admin-helper", str(data_dir)])
        else:
            exe = str(Path(sys.executable).resolve())
            params = subprocess.list2cmdline(
                ["-m", "local_ai_bridge.mcp_server.admin_helper", str(data_dir)]
            )
        info = shell.ShellExecuteEx(
            fMask=shellcon.SEE_MASK_NOCLOSEPROCESS | shellcon.SEE_MASK_FLAG_NO_UI,
            lpVerb="runas",
            lpFile=exe,
            lpParameters=params,
            lpDirectory=str(data_dir),
            nShow=win32con.SW_HIDE,
        )
        self.process = info["hProcess"]

    def _spawn_task(self, data_dir: Path):
        status = query_scheduled_task(data_dir)
        if not status["task_registered"] or not status["task_eligible"]:
            raise PermissionError(
                status["reason"] or "Scheduled Task not registered for this build"
            )
        result = subprocess.run(
            [str(SYSTEM / "schtasks.exe"), "/Run", "/TN", TASK_NAME],
            capture_output=True,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError("Failed to start Scheduled Task admin helper")

    def _ensure_started_locked(self, data_dir: Path, mode: str) -> None:
        if self.pipe_name and self.token:
            try:
                if self._call_pipe({"action": "ping"}).get("ok"):
                    with self._state_lock:
                        self._running = True
                    return
            except pywintypes.error, OSError, ValueError, RuntimeError:
                self._reset()
        pipe_name, token = write_handoff(data_dir)
        self.pipe_name = pipe_name
        self.token = token
        try:
            if mode == "task":
                self._spawn_task(data_dir)
            else:
                self._spawn_portable(data_dir)
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                try:
                    win32pipe.WaitNamedPipe(pipe_name, 250)
                    if self._call_pipe({"action": "ping"}).get("ok"):
                        with self._state_lock:
                            self._running = True
                        return
                except pywintypes.error, OSError, ValueError, RuntimeError:
                    time.sleep(0.15)
            raise TimeoutError("Elevated helper did not respond")
        except BaseException:
            with contextlib.suppress(OSError):
                (data_dir / HANDOFF_FILE).unlink(missing_ok=True)
            self._reset()
            raise

    def ensure_started(self, data_dir: Path, mode: str) -> None:
        with self.lock:
            self._ensure_started_locked(data_dir, mode)

    def execute(self, data_dir: Path, mode: str, cwd: Path, command: str) -> dict:
        with self.lock:
            self._ensure_started_locked(data_dir, mode)
            reply = self._call_pipe(
                {"action": "exec", "cwd": str(cwd), "command": command, "timeout": 60}
            )
            if "error" in reply:
                raise RuntimeError(reply["error"])
            return reply

    def stop(self) -> None:
        with self.lock:
            if self.pipe_name and self.token:
                with contextlib.suppress(pywintypes.error, OSError, ValueError, RuntimeError):
                    self._call_pipe({"action": "shutdown"})
            self._reset()


_BRIDGE = AdminBridge()


def uac_status(db, data_dir: Path) -> dict:
    row = db.execute("SELECT value FROM app_settings WHERE key='uac_mode'").fetchone()
    mode = row["value"] if row and row["value"] in ("portable", "task") else "portable"
    info = query_scheduled_task(data_dir)
    return {
        "mode": mode,
        "helper_running": _BRIDGE.is_alive(),
        **info,
    }


def start_admin_helper(data_dir: Path, mode: str) -> None:
    _BRIDGE.ensure_started(data_dir, mode)


def stop_admin_helper() -> None:
    _BRIDGE.stop()


def configure_uac_task(install: bool, data_dir: Path) -> dict:
    stop_admin_helper()
    return install_scheduled_task(data_dir) if install else uninstall_scheduled_task(data_dir)


def elevate(
    command: str,
    *,
    cwd: Path | None = None,
    data_dir: Path | None = None,
    mode: str = "portable",
) -> dict:
    folder = cwd or SYSTEM
    if data_dir is None:
        raise PermissionError("Admin helper data directory required")
    return _BRIDGE.execute(data_dir, mode, folder, command)


def powershell(folder: Path, command: str) -> dict:
    return run_powershell_process(folder, command, timeout=30, allow_admin=False)


def with_windows_modules(command: str) -> str:
    """Stop a read-only command from loading a module planted in the user's Documents folder."""
    modules = SYSTEM / "WindowsPowerShell/v1.0/Modules"
    return f"$env:PSModulePath='{modules}'\n{command}"


def read_only_shell(folder: Path, command: str) -> dict:
    if arguments := read_only_git(command):
        if shell.IsUserAnAdmin():
            raise PermissionError
        return run_git(folder, arguments)
    return powershell(folder, with_windows_modules(command))


def _is_global_ip_literal(host: str) -> bool | None:
    try:
        return ip_address(host.strip("[]")).is_global
    except ValueError:
        return None


def origin(url):
    parts = urlsplit(url)
    raw_host = parts.hostname or ""
    if raw_host.endswith("."):
        raise PermissionError
    host = raw_host.casefold()
    if (
        not host
        or parts.username is not None
        or "\\" in url
        or not url.isascii()
        or not url.isprintable()
        or " " in url
    ):
        raise PermissionError
    is_loopback_http = parts.scheme == "http" and host in ("localhost", "127.0.0.1", "::1")
    if parts.scheme != "https" and not is_loopback_http:
        raise PermissionError
    if parts.scheme == "https":
        if host in ("localhost", "localhost.localdomain") or host.endswith(
            (".localhost", ".local", ".internal")
        ):
            raise PermissionError
        if _is_global_ip_literal(host) is False:
            raise PermissionError
    return (parts.scheme, host, parts.port or (443 if parts.scheme == "https" else 80))


def _pin_public_host(scheme: str, host: str, port: int) -> list[str]:
    if scheme != "https":
        return []
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise PermissionError from None
    resolved: list[str] = []
    for info in infos:
        addr = info[4][0].split("%", 1)[0]
        if not ip_address(addr).is_global:
            raise PermissionError
        if addr not in resolved:
            resolved.append(addr)
    if not resolved:
        raise PermissionError
    if _is_global_ip_literal(host) is True:
        return ["--host-resolver-rules=MAP * ~NOTFOUND"]
    pinned = resolved[0]
    mapped = f"[{pinned}]" if ":" in pinned else pinned
    return [f"--host-resolver-rules=MAP {host} {mapped},MAP * ~NOTFOUND"]


def browse(url, steps):
    from playwright.sync_api import Error, sync_playwright

    if shell.IsUserAnAdmin():
        raise PermissionError
    site = origin(url)
    resolver_args = _pin_public_host(*site)

    def route(request):
        try:
            if origin(request.request.url) == site:
                return request.continue_()
        except ValueError, PermissionError:
            pass
        request.abort()

    with sync_playwright() as pw:
        options = dict(
            headless=True,
            chromium_sandbox=True,
            env=clean_env(),
            timeout=12000,
            args=resolver_args,
        )
        try:
            browser = pw.chromium.launch(channel="chrome", **options)
        except Error:
            browser = pw.chromium.launch(channel="msedge", **options)
        try:
            context = browser.new_context(accept_downloads=False, service_workers="block")
            context.route("**/*", route)
            context.route_web_socket("**/*", lambda ws: ws.close())
            page = context.new_page()
            page.set_default_timeout(3500)
            page.goto(url, wait_until="domcontentloaded", timeout=10000)
            for step in steps:
                if origin(page.url) != site:
                    raise PermissionError
                node = page.locator("css=" + step.selector)
                if step.action == "click":
                    node.click()
                elif step.action == "fill":
                    node.fill(step.text)
                else:
                    node.wait_for(state="visible")
            if origin(page.url) != site:
                raise PermissionError
            text = page.locator("body").inner_text()
            return {
                "title": page.title()[:250],
                "text": text[:12000],
                "truncated": len(text) > 12000,
            }
        finally:
            browser.close()
