from __future__ import annotations

from flask import Blueprint, abort, jsonify, request

from database.audit import audit_event
from database.findings import finding_record_access, list_finding_records, set_finding_status
from database.risk import list_risk_assessments

from ..security import current_user, login_required, role_required


blueprint = Blueprint("api_findings", __name__)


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
        status = request.form.get("status", "")
        note = request.form.get("note", "")[:1000].strip()
        if status in {"risk_accepted", "false_positive"} and not note:
            raise ValueError("Enter a justification for this status change.")
        set_finding_status(record_id, status, user["id"], note)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    audit_event(user["id"], "finding_status_changed", "finding", str(record_id), "success", request.form.get("status", ""))
    return jsonify({"record_id": record_id, "status": request.form.get("status")})


@blueprint.get("/api/risk")
@login_required
def risk_api():
    user = current_user()
    owner_id = None if user["role"] == "administrator" else user["id"]
    return jsonify(list_risk_assessments(request.args.get("limit", 100, type=int), owner_id))
