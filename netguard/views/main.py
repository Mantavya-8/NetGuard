from __future__ import annotations

from flask import (
    Blueprint,
    abort,
    current_app,
    jsonify,
    redirect,
    render_template,
    session,
    url_for,
)

from database import dashboard_stats, dashboard_metrics, list_scans as db_list_scans

from ..security import current_user, login_required

blueprint = Blueprint("main", __name__)


@blueprint.get("/")
@login_required
def index():
    return redirect(url_for("main.dashboard"))


@blueprint.get("/healthz")
def healthz():
    return jsonify({"status": "ok", "database": "ok", "worker": current_app.extensions["scan_worker"].is_running()})


@blueprint.get("/dashboard")
@login_required
def dashboard():
    user = current_user()
    scans = db_list_scans(50, None if user["role"] == "administrator" else user["id"])
    owner_id = None if user["role"] == "administrator" else user["id"]
    risk = dashboard_stats(owner_id)
    metrics = dashboard_metrics(owner_id)
    totals = {
        "scans": len(scans),
        "findings": sum(s["finding_count"] for s in scans),
        "completed": sum(s["status"] == "completed" for s in scans),
    }
    return render_template(
        "dashboard.html",
        scans=scans,
        totals=totals,
        risk=risk,
        metrics=metrics,
        username=session.get("username"),
        user=user,
        workspace_views=WORKSPACE_VIEWS,
    )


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
