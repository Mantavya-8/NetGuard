"""NetGuard Flask application factory."""

import os
from collections import defaultdict, deque
from pathlib import Path

from flask import Flask, Response, render_template

from database import get_user_by_id, init_db
from scheduler import ScheduleRunner
from worker import ScanWorker

from .config import Settings
from .security import MIN_PASSWORD_LENGTH, csrf_token, current_user, validate_csrf
from .views import api_admin, api_assets, api_findings, api_remediation, api_schedules, auth, main, scans

BASE_DIR = Path(__file__).resolve().parent.parent


def create_app(config: dict | None = None) -> Flask:
    settings = Settings.from_env(BASE_DIR)
    app = Flask(__name__, root_path=str(BASE_DIR), instance_path=str(BASE_DIR / "instance"))
    app.config.from_mapping(
        SECRET_KEY=settings.secret_key,
        ENVIRONMENT=settings.environment,
        DEBUG=settings.debug,
        MAX_CONTENT_LENGTH=settings.max_content_length,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=settings.secure_cookie,
        PERMANENT_SESSION_LIFETIME=settings.session_lifetime,
        LOGIN_ATTEMPT_LIMIT=settings.login_attempt_limit,
        LOGIN_WINDOW_SECONDS=settings.login_window_seconds,
        UPLOAD_MAX_BYTES=settings.upload_max_bytes,
    )
    if config is not None:
        app.config.update(config)
    init_db()
    app.extensions.update(
        get_user=get_user_by_id,
        login_failures=defaultdict(deque),
        scan_worker=ScanWorker(),
        schedule_runner=ScheduleRunner(),
    )
    app.before_request(validate_csrf)
    app.after_request(add_security_headers)
    app.context_processor(security_context)
    app.register_error_handler(413, request_too_large)
    app.register_error_handler(500, internal_error)
    for routes in (auth, scans, main, api_assets, api_findings, api_remediation, api_schedules, api_admin):
        app.register_blueprint(routes.blueprint)
    return app


def add_security_headers(response: Response) -> Response:
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "style-src-attr 'unsafe-inline'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


def security_context() -> dict:
    return {
        "csrf_token": csrf_token,
        "current_user": current_user(),
        "min_password_length": MIN_PASSWORD_LENGTH,
        "public_registration_enabled": os.environ.get("NETGUARD_ALLOW_PUBLIC_REGISTRATION") == "1",
    }


def request_too_large(_error):
    return render_template("error.html", error="The uploaded request is too large."), 413


def internal_error(_error):
    return render_template("error.html", error="An unexpected application error occurred."), 500
