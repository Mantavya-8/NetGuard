from __future__ import annotations

from flask import Blueprint, jsonify, redirect, render_template, request, url_for

from database.audit import list_audit_events
from database.notifications import list_notifications
from database.scopes import create_scope, list_scopes
from scope import normalize_expiry, normalize_scope

from ..security import current_user, login_required, role_required


blueprint = Blueprint("api_admin", __name__)


@blueprint.get("/api/notifications")
@login_required
def notifications_api():
    return jsonify(list_notifications(current_user()["id"], request.args.get("unread") == "1"))


@blueprint.get("/api/audit")
@role_required("administrator")
def audit_api():
    return jsonify(list_audit_events(request.args.get("limit", 100, type=int)))


@blueprint.route("/scopes", methods=["GET", "POST"])
@role_required("administrator")
def scopes():
    if request.method == "POST":
        try:
            kind = request.form.get("kind", "")
            value = normalize_scope(kind, request.form.get("value", ""))
            exclusions = []
            if request.form.get("exclusion"):
                exclusions.append({"kind": kind, "value": normalize_scope(kind, request.form["exclusion"])})
            ports = [int(item.strip()) for item in request.form.get("approved_ports", "").split(",") if item.strip()]
            if any(port < 1 or port > 65535 for port in ports):
                raise ValueError("Approved ports must be between 1 and 65535")
            create_scope(current_user()["id"], kind=kind, value=value,
                         include_subdomains=request.form.get("include_subdomains") == "on",
                         allow_private=request.form.get("allow_private") == "on",
                         exclusions=exclusions, approved_ports=ports or None, notes=request.form.get("notes", "").strip(),
                         expires_at=normalize_expiry(request.form["expires_at"]) if request.form.get("expires_at") else None,
                         max_targets=max(1, int(request.form.get("max_targets", "1"))))
            return redirect(url_for("api_admin.scopes"))
        except (ValueError, TypeError, OverflowError) as error:
            return render_template("scopes.html", scopes=list_scopes(), error=str(error)), 400
    return render_template("scopes.html", scopes=list_scopes())
