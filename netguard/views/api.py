from __future__ import annotations

from flask import (
    Blueprint,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from database import (
    create_scope,
    list_scopes,
    create_schedule,
    list_assets,
    list_finding_records,
    list_notifications,
    list_schedules,
    set_finding_status,
    audit_event,
    create_remediation,
    finding_record_access,
    list_audit_events,
    list_remediation_tasks,
    list_risk_assessments,
    remediation_metrics,
    remediation_access,
    update_asset,
    update_remediation,
)
from scope import authorize_target, normalize_scope

from scanner import validate_target
from assessment import assess_url
from scheduler import next_execution

from ..security import current_user, login_required, role_required

blueprint = Blueprint("api", __name__)


@blueprint.get("/api/assets")
@login_required
def assets_api():
    user = current_user()
    owner_id = None if user["role"] == "administrator" else user["id"]
    return jsonify(list_assets(request.args.get("limit", 100, type=int), request.args.get("search", ""), owner_id))


@blueprint.post("/api/assets/<int:asset_id>")
@role_required("administrator", "security_analyst")
def asset_update_api(asset_id: int):
    user = current_user()
    visible_assets = {asset["id"] for asset in list_assets(500, "", None if user["role"] == "administrator" else user["id"])}
    if asset_id not in visible_assets:
        abort(404)
    fields = {key: request.form[key] for key in ("display_name", "hostname", "domain_name", "mac_address", "os_name", "os_confidence", "owner", "department", "asset_group", "risk_level") if key in request.form}
    for key in ("criticality", "internet_exposed"):
        if key in request.form:
            fields[key] = int(request.form[key])
    if "tags" in request.form:
        fields["tags"] = request.form["tags"]
    try:
        update_asset(asset_id, **fields)
    except (ValueError, TypeError) as error:
        return jsonify({"error": str(error)}), 400
    audit_event(user["id"], "asset_updated", "asset", str(asset_id), "success")
    return jsonify({"asset_id": asset_id, "status": "updated"})


@blueprint.get("/api/vulnerabilities")
@login_required
def vulnerabilities_api():
    user = current_user()
    owner_id = None if user["role"] == "administrator" else user["id"]
    return jsonify(list_finding_records(request.args.get("limit", 100, type=int), request.args.get("status"), owner_id))


@blueprint.post("/api/vulnerabilities/<int:record_id>/status")
@role_required("administrator", "security_analyst")
def vulnerability_status_api(record_id: int):
    user = current_user()
    if not finding_record_access(record_id, user["id"], user["role"]):
        abort(404)
    try:
        set_finding_status(record_id, request.form.get("status", ""), user["id"], request.form.get("note", "")[:1000])
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    audit_event(user["id"], "finding_status_changed", "finding", str(record_id), "success", request.form.get("status", ""))
    return jsonify({"record_id": record_id, "status": request.form.get("status")})


@blueprint.post("/api/assess-url")
@role_required("administrator", "security_analyst")
def assess_url_api():
    user = current_user()
    try:
        url = request.form.get("url", "") or (request.get_json(silent=True) or {}).get("url", "")
        result = assess_url(url, list_scopes(None if user["role"] == "administrator" else user["id"]))
        audit_event(user["id"], "url_assessment", "url", url, "success")
        return jsonify(result)
    except (ValueError, OSError) as error:
        audit_event(user["id"], "url_assessment", "url", request.form.get("url", ""), "denied", str(error))
        return jsonify({"error": str(error)}), 400


@blueprint.route("/api/schedules", methods=["GET", "POST"])
@role_required("administrator", "security_analyst")
def schedules_api():
    user = current_user()
    if request.method == "GET":
        return jsonify(list_schedules(None if user["role"] == "administrator" else user["id"]))
    try:
        target = validate_target(request.form.get("target", ""))
        scope = authorize_target(target, list_scopes(None if user["role"] == "administrator" else user["id"]))
        frequency = request.form.get("frequency", "daily")
        next_run = request.form.get("next_run_at") or next_execution(frequency)
        schedule_id = create_schedule(user["id"], request.form.get("name", "Scheduled scan"), target, request.form.get("mode", "quick"), frequency, next_run)
        audit_event(user["id"], "schedule_created", "schedule", str(schedule_id), "success", f"scope_id={scope.get('id')}")
        return jsonify({"id": schedule_id}), 201
    except (ValueError, TypeError) as error:
        return jsonify({"error": str(error)}), 400


@blueprint.get("/api/notifications")
@login_required
def notifications_api():
    return jsonify(list_notifications(current_user()["id"], request.args.get("unread") == "1"))


@blueprint.get("/api/risk")
@login_required
def risk_api():
    user = current_user()
    owner_id = None if user["role"] == "administrator" else user["id"]
    return jsonify(list_risk_assessments(request.args.get("limit", 100, type=int), owner_id))


@blueprint.get("/api/audit")
@role_required("administrator")
def audit_api():
    return jsonify(list_audit_events(request.args.get("limit", 100, type=int)))


@blueprint.get("/api/remediation/metrics")
@login_required
def remediation_metrics_api():
    user = current_user()
    return jsonify(remediation_metrics(None if user["role"] == "administrator" else user["id"]))


@blueprint.get("/api/remediation")
@login_required
def remediation_list_api():
    user = current_user()
    return jsonify(list_remediation_tasks(request.args.get("limit", 100, type=int), None if user["role"] == "administrator" else user["id"]))


@blueprint.post("/api/remediation")
@role_required("administrator", "security_analyst")
def remediation_create_api():
    user = current_user()
    try:
        finding_record_id = int(request.form["finding_record_id"])
        if not finding_record_access(finding_record_id, user["id"], user["role"]):
            abort(404)
        task_id = create_remediation(finding_record_id, int(request.form["assignee_id"]) if request.form.get("assignee_id") else None, request.form.get("due_at"), request.form.get("notes", ""))
    except (KeyError, ValueError, TypeError) as error:
        return jsonify({"error": str(error)}), 400
    audit_event(user["id"], "remediation_assigned", "remediation", str(task_id), "success")
    return jsonify({"id": task_id}), 201


@blueprint.post("/api/remediation/<int:task_id>")
@role_required("administrator", "security_analyst")
def remediation_update_api(task_id: int):
    user = current_user()
    if not remediation_access(task_id, user["id"], user["role"]):
        abort(404)
    try:
        update_remediation(task_id, request.form.get("status", ""), request.form.get("notes", ""))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    return jsonify({"id": task_id, "status": request.form.get("status")})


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
                         expires_at=request.form.get("expires_at") or None,
                         max_targets=max(1, int(request.form.get("max_targets", "1"))))
            return redirect(url_for("api.scopes"))
        except (ValueError, TypeError) as error:
            return render_template("scopes.html", scopes=list_scopes(), error=str(error)), 400
    return render_template("scopes.html", scopes=list_scopes())
