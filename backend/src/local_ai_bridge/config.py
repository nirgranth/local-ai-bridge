import os
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def default_data_dir() -> Path:
    return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local")) / "LocalAIBridge"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="LAB_", env_file=".env", env_file_encoding="utf-8-sig"
    )

    host: Literal["127.0.0.1"] = "127.0.0.1"
    port: int = Field(default=8787, ge=1, le=65535)
    requests_per_minute: int = Field(default=120, ge=1, le=10000)
    data_dir: Path = Field(default_factory=default_data_dir)
    mcp_tls_config: Path | None = None

    @field_validator("data_dir")
    @classmethod
    def private_directory(cls, path: Path) -> Path:
        if not path.is_absolute() or path.drive.startswith("\\\\") or path.parent == path:
            raise ValueError("Use an absolute local data directory below the drive root")
        return path

    @property
    def database(self) -> Path:
        return self.data_dir / "bridge.sqlite3"

    @property
    def token_file(self) -> Path:
        return self.data_dir / "admin.dpapi"

    @property
    def log_file(self) -> Path:
        return self.data_dir / "bridge.log"
