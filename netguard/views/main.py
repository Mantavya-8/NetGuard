from __future__ import annotations

import sqlite3

from database import get_connection
from flask import (
    Blueprint,
    abort,
    current_app,
    jsonify,
    redirect,
    render_template,
    url_for,
)

from database.dashboard import dashboard_snapshot, recent_scans

from ..security import current_user, login_required

blueprint = Blueprint("main", __name__)


@blueprint.get("/")
@login_required
def index():
    return redirect(url_for("main.dashboard"))


@blueprint.get("/healthz")
def healthz():
    worker = current_app.extensions["scan_worker"]
    scheduler = current_app.extensions["schedule_runner"]
    active = bool(scheduler.thread and scheduler.thread.is_alive())
    try:
        with get_connection() as connection:
            connection.execute("SELECT 1 FROM scans LIMIT 1").fetchone()
        database_ok = True
    except sqlite3.Error:
        database_ok = False
    expected = not (current_app.testing or current_app.config.get("DEMO_MODE"))
    ok = database_ok and (not expected or (active and worker.is_running()))
    return jsonify(status="ok" if ok else "degraded", database="ok" if database_ok else "unavailable",
                   worker=worker.is_running(), scheduler=active), 200 if ok else 503


@blueprint.get("/dashboard")
@login_required
def dashboard():
    user = current_user()
    owner_id = None if user["role"] == "administrator" else user["id"]
    summary = dashboard_snapshot(owner_id)
    score = summary["score"]
    return render_template(
        "dashboard.html",
        scans=recent_scans(owner_id),
        summary=summary,
        posture_grade=None if score is None else _posture_grade(score),
        user=user,
    )


@blueprint.get("/api/dashboard")
@login_required
def dashboard_api():
    user = current_user()
    owner_id = None if user["role"] == "administrator" else user["id"]
    return jsonify(dashboard_snapshot(owner_id))


def _posture_grade(score: float) -> str:
    if score < 20:
        return "A"
    if score < 40:
        return "B"
    if score < 60:
        return "C"
    if score < 80:
        return "D"
    return "F"


WORKSPACE_VIEWS = {
    "assets": {"label": "Assets", "roles": {"administrator", "security_analyst", "viewer"}},
    "vulnerabilities": {"label": "Vulnerabilities", "roles": {"administrator", "security_analyst", "viewer"}},
    "queue": {"label": "Scan queue", "roles": {"administrator", "security_analyst"}},
    "schedules": {"label": "Schedules", "roles": {"administrator", "security_analyst"}},
    "comparison": {"label": "Comparison", "roles": {"administrator", "security_analyst", "viewer"}},
    "risk": {"label": "Risk", "roles": {"administrator", "security_analyst", "viewer"}},
    "notifications": {"label": "Notifications", "roles": {"administrator", "security_analyst", "viewer"}},
    "audit": {"label": "Audit log", "roles": {"administrator"}},
    "remediation": {"label": "Remediation", "roles": {"administrator", "security_analyst", "viewer"}},
}


@blueprint.get("/workspace/<view>")
@login_required
def workspace(view: str):
    definition = WORKSPACE_VIEWS.get(view)
    user = current_user()
    if definition is None:
        abort(404)
    if user["role"] not in definition["roles"]:
        abort(403)
    return render_template("workspace.html", view=view, view_label=definition["label"], user=user, workspace_views=WORKSPACE_VIEWS)
