"""Serve a local, read-only NetGuard demo with a separate database."""

from __future__ import annotations

import argparse
import secrets
from pathlib import Path

from flask import Flask, abort, request

import database
from netguard import create_app
from seed_demo import DEMO_DB_PATH, seed_demo


def create_demo_app(path: Path = DEMO_DB_PATH) -> Flask:
    # The demo runs in its own process with its own SQLite database.
    seed_demo(path)
    database.DB_PATH = path
    app = create_app({
        "DEBUG": False,
        "DEMO_MODE": True,
        "SECRET_KEY": secrets.token_hex(32),
        "SESSION_COOKIE_NAME": "netguard_demo",
        "SESSION_COOKIE_SECURE": False,
    })

    @app.before_request
    def read_only_demo() -> None:
        if request.endpoint in {"auth.setup", "auth.register"}:
            abort(404)
        if request.method not in {"GET", "HEAD", "OPTIONS"} and request.endpoint not in {"auth.login", "auth.logout"}:
            abort(403)

    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5050)
    args = parser.parse_args()
    app = create_demo_app()
    try:
        from waitress import serve
    except ImportError:
        app.run(host=args.host, port=args.port)
    else:
        serve(app, host=args.host, port=args.port)
