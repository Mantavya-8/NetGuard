from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _persistent_secret(instance_path: Path) -> str:
    secret_path = instance_path / "secret.key"
    instance_path.mkdir(parents=True, exist_ok=True)
    if secret_path.exists():
        value = secret_path.read_text(encoding="utf-8").strip()
        if len(value) >= 32:
            return value
    value = secrets.token_urlsafe(48)
    secret_path.write_text(value, encoding="utf-8")
    return value


def _load_local_env(base_dir: Path) -> None:
    env_path = base_dir / ".env"
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        os.environ.setdefault(name.strip(), value.strip().strip('"').strip("'"))


@dataclass(frozen=True)
class Settings:
    secret_key: str
    environment: str
    debug: bool
    secure_cookie: bool
    session_lifetime: timedelta
    max_content_length: int
    upload_max_bytes: int
    max_concurrent_scans: int
    login_attempt_limit: int
    login_window_seconds: int

    @classmethod
    def from_env(cls, base_dir: Path) -> "Settings":
        _load_local_env(base_dir)
        environment = os.environ.get("NETGUARD_ENV", "development").lower()
        if environment not in {"development", "testing", "production"}:
            raise ValueError("NETGUARD_ENV must be development, testing, or production")
        instance_path = base_dir / "instance"
        configured_key = os.environ.get("NETGUARD_SECRET_KEY", "").strip()
        if environment == "production" and (
            len(configured_key) < 32 or configured_key.lower().startswith("replace-with-")
        ):
            raise ValueError("NETGUARD_SECRET_KEY must be set in production")
        secret_key = configured_key or _persistent_secret(instance_path)
        max_content_length = int(os.environ.get("NETGUARD_MAX_CONTENT_LENGTH", 8 * 1024 * 1024))
        upload_max_bytes = int(os.environ.get("NETGUARD_UPLOAD_MAX_BYTES", 5 * 1024 * 1024))
        max_concurrent_scans = int(os.environ.get("MAX_CONCURRENT_SCANS", "1"))
        if not 1024 <= max_content_length <= 64 * 1024 * 1024:
            raise ValueError("NETGUARD_MAX_CONTENT_LENGTH must be between 1024 and 64 MiB")
        if not 1024 <= upload_max_bytes <= max_content_length:
            raise ValueError("NETGUARD_UPLOAD_MAX_BYTES must be between 1 KiB and MAX_CONTENT_LENGTH")
        if not 1 <= max_concurrent_scans <= 4:
            raise ValueError("MAX_CONCURRENT_SCANS must be between 1 and 4")
        debug = _env_bool("NETGUARD_DEBUG", False) and environment != "production"
        secure_cookie = _env_bool("NETGUARD_SECURE_COOKIE", environment == "production")
        return cls(
            secret_key=secret_key,
            environment=environment,
            debug=debug,
            secure_cookie=secure_cookie,
            session_lifetime=timedelta(seconds=int(os.environ.get("NETGUARD_SESSION_LIFETIME_SECONDS", 8 * 3600))),
            max_content_length=max_content_length,
            upload_max_bytes=upload_max_bytes,
            max_concurrent_scans=max_concurrent_scans,
            login_attempt_limit=int(os.environ.get("NETGUARD_LOGIN_ATTEMPT_LIMIT", "5")),
            login_window_seconds=int(os.environ.get("NETGUARD_LOGIN_WINDOW_SECONDS", "900")),
        )
