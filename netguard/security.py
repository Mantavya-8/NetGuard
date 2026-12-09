from __future__ import annotations

import hmac
import secrets
import time
from collections.abc import Callable
from functools import wraps
from typing import Any, ParamSpec, TypeVar, cast
from urllib.parse import urlsplit

from flask import Response, abort, current_app, redirect, request, session, url_for


MIN_PASSWORD_LENGTH = 12

ViewArgs = ParamSpec("ViewArgs")
ViewResult = TypeVar("ViewResult")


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
        return url_for("main.dashboard")
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc or not value.startswith("/") or value.startswith("//"):
        return url_for("main.dashboard")
    return value


def current_user() -> dict[str, Any] | None:
    user_id = session.get("user_id")
    if not user_id:
        return None
    get_user = cast(Callable[[int], dict[str, Any] | None], current_app.extensions["get_user"])
    return get_user(user_id)


def login_required(view: Callable[ViewArgs, ViewResult]) -> Callable[ViewArgs, ViewResult | Response]:
    @wraps(view)
    def wrapped(*args: ViewArgs.args, **kwargs: ViewArgs.kwargs) -> ViewResult | Response:
        if not session.get("user_id"):
            return redirect(url_for("auth.login", next=request.full_path))
        return view(*args, **kwargs)

    return wrapped


def role_required(
    *roles: str,
) -> Callable[[Callable[ViewArgs, ViewResult]], Callable[ViewArgs, ViewResult | Response]]:
    allowed = set(roles)

    def decorator(view: Callable[ViewArgs, ViewResult]) -> Callable[ViewArgs, ViewResult | Response]:
        @wraps(view)
        def wrapped(*args: ViewArgs.args, **kwargs: ViewArgs.kwargs) -> ViewResult | Response:
            user = current_user()
            if not user:
                return redirect(url_for("auth.login", next=request.full_path))
            if user.get("role") not in allowed:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def can_access_scan(scan: dict, user: dict[str, Any] | None = None) -> bool:
    user = user or current_user()
    if not user:
        return False
    return user.get("role") == "administrator" or scan.get("owner_id") == user.get("id")


def login_is_limited(key: str) -> bool:
    now = time.monotonic()
    failures = current_app.extensions["login_failures"][key]
    window = current_app.config["LOGIN_WINDOW_SECONDS"]
    while failures and failures[0] <= now - window:
        failures.popleft()
    return len(failures) >= current_app.config["LOGIN_ATTEMPT_LIMIT"]


def record_login_failure(key: str) -> None:
    current_app.extensions["login_failures"][key].append(time.monotonic())


def clear_login_failures(key: str) -> None:
    current_app.extensions["login_failures"].pop(key, None)
