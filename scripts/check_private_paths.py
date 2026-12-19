"""Fail packaging when a binary contains this PC's user, computer or checkout path.

Runs with the packaging interpreter, because unpacking the frozen service needs PyInstaller.
"""

import marshal
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENCODINGS = ("utf-8", "utf-16-le")
CONTEXT = 60


def path_spellings(path):
    text = str(path)
    return {text, text.replace("\\", "/"), text.replace("\\", "\\\\")}


def patterns():
    """Paths match anywhere. Bare names need a boundary, so a longer word is not a finding."""
    searches = {
        "user profile path": path_spellings(Path.home()),
        "checkout path": path_spellings(ROOT),
    }
    names = {"username": os.environ["USERNAME"], "computer name": os.environ["COMPUTERNAME"]}
    for encoding in ENCODINGS:
        for label, spellings in searches.items():
            for text in spellings:
                yield label, encoding, re.compile(re.escape(text.encode(encoding)), re.I)
        padding = rb"\x00" if encoding == "utf-16-le" else b""
        for label, name in names.items():
            expression = (
                rb"(?<![a-z0-9]"
                + padding
                + rb")"
                + re.escape(name.encode(encoding))
                + rb"(?![a-z0-9]"
                + padding
                + rb")"
            )
            yield label, encoding, re.compile(expression, re.I)


def frozen_members(path):
    """Yield the decompressed contents of a PyInstaller executable, including its bytecode."""
    from PyInstaller.archive.readers import ArchiveReadError, CArchiveReader

    try:
        archive = CArchiveReader(str(path))
    except ArchiveReadError:
        return
    for name, entry in archive.toc.items():
        if entry[-1] != "z":
            yield name, archive.extract(name)
            continue
        modules = archive.open_embedded_archive(name)
        for module in modules.toc:
            code = modules.extract(module)
            if code is not None:
                yield f"{name}/{module}", marshal.dumps(code)


def contents(path):
    yield "", path.read_bytes()
    if path.suffix.lower() == ".exe":
        yield from frozen_members(path)
    elif zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            for name in archive.namelist():
                yield name, archive.read(name)


def scan(target, searches):
    files = [target] if target.is_file() else [p for p in target.rglob("*") if p.is_file()]
    if not files:
        raise SystemExit(f"Nothing to scan in {target}")
    blobs = findings = 0
    for path in files:
        for member, data in contents(path):
            blobs += 1
            for label, encoding, search in searches:
                for match in search.finditer(data):
                    findings += 1
                    around = data[max(0, match.start() - CONTEXT) : match.end() + CONTEXT]
                    where = f"{path.name}:{member}" if member else path.name
                    print(f"FOUND {label} ({encoding}) in {where}: {around!r}")
    print(f"{target.name}: {findings} matches in {len(files)} files ({blobs} scanned parts)")
    return findings


def find_7zip():
    installed = Path(os.environ["PROGRAMFILES"]) / "7-Zip/7z.exe"
    found = shutil.which("7z") or (str(installed) if installed.is_file() else None)
    if not found:
        raise SystemExit("7-Zip is required to check what the installers contain. Install 7-Zip.")
    return found


def scan_installer(installer, searches):
    extractor = find_7zip()
    findings = scan(installer, searches)
    with tempfile.TemporaryDirectory(prefix="lab-payload-") as folder:
        payload = Path(folder) / "payload"
        subprocess.run(
            [extractor, "x", "-y", f"-o{payload}", str(installer)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        return findings + scan(payload, searches)


def main():
    if sys.argv[1:] == ["--check-tools"]:
        find_7zip()
        return
    searches = list(patterns())
    findings = 0
    for argument in sys.argv[1:]:
        target = Path(argument)
        is_installer = target.name.endswith(("-setup.exe", "-portable.exe"))
        findings += (scan_installer if is_installer else scan)(target, searches)
    if findings:
        raise SystemExit(f"{findings} private names or paths found in packaged files")


if __name__ == "__main__":
    main()
