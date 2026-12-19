"""Windows current-user administrator token. No provider secrets are accepted."""

import os
import re
import secrets
from pathlib import Path
from tempfile import NamedTemporaryFile

import pywintypes
import win32crypt

_UI_FORBIDDEN = 1
_TOKEN = re.compile(r"lab_admin_[A-Za-z0-9_-]{43}")


def read_token(path: Path) -> str:
    try:
        _, data = win32crypt.CryptUnprotectData(path.read_bytes(), None, None, None, _UI_FORBIDDEN)
        token = data.decode("ascii")
        if not _TOKEN.fullmatch(token):
            raise ValueError
        return token
    except FileNotFoundError:
        raise RuntimeError(
            "Missing admin.dpapi. Start Local AI Bridge first and use the same "
            "LAB_DATA_DIR in both shells."
        ) from None
    except OSError:
        raise RuntimeError("Cannot access admin.dpapi. Check data folder permissions.") from None
    except ValueError, pywintypes.error:
        raise RuntimeError(
            "Cannot decrypt admin.dpapi. Check your Windows login or stop Local AI Bridge and "
            "use 'lab rotate-token' to reset access."
        ) from None


def provision_token(path: Path, *, replace: bool = False) -> str:
    if not replace and path.exists():
        return read_token(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    token = "lab_admin_" + secrets.token_urlsafe(32)
    try:
        protected = win32crypt.CryptProtectData(
            token.encode("ascii"),
            "Local AI Bridge administrator",
            None,
            None,
            None,
            _UI_FORBIDDEN,
        )
    except pywintypes.error:
        raise RuntimeError(
            "Windows DPAPI unavailable. Run Local AI Bridge under your Windows login."
        ) from None
    with NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        temp.write(protected)
    try:
        if replace:
            os.replace(temp.name, path)
        else:
            # On Windows rename never overwrites a concurrent creator's file.
            os.rename(temp.name, path)
    except FileExistsError:
        return read_token(path)
    finally:
        Path(temp.name).unlink(missing_ok=True)
    return token
