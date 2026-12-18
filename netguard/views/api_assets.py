from __future__ import annotations

import json

from flask import Blueprint, abort, jsonify, request

from database.assets import asset_access, list_assets, update_asset
from database.audit import audit_event
from database.scopes import list_scopes
from assessment import assess_url

from ..security import current_user, login_required, role_required


blueprint = Blueprint("api_assets", __name__)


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
    if not asset_access(asset_id, None if user["role"] == "administrator" else user["id"]):
        abort(404)
    fields = {key: request.form[key] for key in ("display_name", "hostname", "domain_name", "mac_address", "os_name", "os_confidence", "owner", "department", "asset_group", "risk_level") if key in request.form}
    for key, low, high in (("criticality", 1, 5), ("internet_exposed", 0, 1)):
        if key in request.form:
            value = request.form.get(key, type=int)
            if value is None or not low <= value <= high:
                return jsonify(error=f"Invalid {key}"), 400
            fields[key] = value
    if "risk_level" in fields and fields["risk_level"] not in {"unknown","info","low","medium","high","critical"}:
        return jsonify(error="Invalid risk level"), 400
    if "tags" in request.form:
        raw = request.form["tags"]
        try:
            tags = json.loads(raw)
        except ValueError:
            tags = raw.split(",")
        if not isinstance(tags, list):
            tags = raw.split(",")
        if any(not isinstance(tag, str) or len(tag) > 100 for tag in tags) or len(tags) > 100:
            return jsonify(error="Invalid asset tags"), 400
        fields["tags"] = json.dumps(list(dict.fromkeys(tag.strip() for tag in tags if tag.strip())))
    try:
        update_asset(asset_id, **fields)
    except (ValueError, TypeError) as error:
        return jsonify({"error": str(error)}), 400
    audit_event(user["id"], "asset_updated", "asset", str(asset_id), "success")
    return jsonify({"asset_id": asset_id, "status": "updated"})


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
