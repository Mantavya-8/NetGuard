from __future__ import annotations

import hmac
import secrets
import time
from collections import defaultdict, deque
from functools import wraps
from urllib.parse import urlsplit

from flask import abort, current_app, redirect, request, session, url_for


_login_failures: dict[str, deque[float]] = defaultdict(deque)


MIN_PASSWORD_LENGTH = 12


def validate_password(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")


def csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def validate_csrf() -> None:
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return
    expected = session.get("csrf_token")
    supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    if not expected or not supplied or not hmac.compare_digest(str(expected), str(supplied)):
        abort(400, description="Invalid or missing CSRF token")


def safe_next_url(value: str | None) -> str:
    if not value:
        return url_for("dashboard")
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc or not value.startswith("/") or value.startswith("//"):
        return url_for("dashboard")
    return value


def current_user() -> dict | None:
    return current_app.extensions["get_user"](session.get("user_id")) if session.get("user_id") else None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.full_path))
        return view(*args, **kwargs)

    return wrapped


def role_required(*roles: str):
    allowed = set(roles)

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user:
                return redirect(url_for("login", next=request.full_path))
            if user.get("role") not in allowed:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def can_access_scan(scan: dict, user: dict | None = None) -> bool:
    user = user or current_user()
    if not user:
        return False
    return user.get("role") == "administrator" or scan.get("owner_id") == user.get("id")


def login_is_limited(key: str) -> bool:
    now = time.monotonic()
    failures = _login_failures[key]
    window = current_app.config["LOGIN_WINDOW_SECONDS"]
    while failures and failures[0] <= now - window:
        failures.popleft()
    return len(failures) >= current_app.config["LOGIN_ATTEMPT_LIMIT"]


def record_login_failure(key: str) -> None:
    _login_failures[key].append(time.monotonic())


def clear_login_failures(key: str) -> None:
    _login_failures.pop(key, None)
