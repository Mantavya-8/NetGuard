from __future__ import annotations

from flask import Blueprint, jsonify, request

from database.audit import audit_event
from database.schedules import create_schedule, list_schedules
from database.scopes import list_scopes
from scope import authorize_target
from scanner import validate_target
from scheduler import next_execution

from ..security import current_user, role_required


blueprint = Blueprint("api_schedules", __name__)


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
    except (ValueError, TypeError, OverflowError) as error:
        return jsonify({"error": str(error)}), 400
