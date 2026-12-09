from __future__ import annotations

from flask import Blueprint, abort, jsonify, request

from database.audit import audit_event
from database.findings import finding_record_access
from database.remediation import create_remediation, list_remediation_tasks, remediation_access, remediation_metrics, update_remediation

from ..security import current_user, login_required, role_required


blueprint = Blueprint("api_remediation", __name__)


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
