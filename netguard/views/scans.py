from __future__ import annotations

from pathlib import Path
from tempfile import NamedTemporaryFile

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from database import (
    create_scan,
    get_scan,
    get_job_for_scan,
    import_scan,
    list_scans as db_list_scans,
    list_scopes,
    list_jobs,
    request_job_cancel,
    compare_scans,
    audit_event,
)
from importers import parse_security_report, validate_inventory
from report_generator import download_report
from scope import authorize_target

from scanner import validate_target
from exports import findings_csv, findings_json

from ..security import can_access_scan, current_user, login_required, role_required

blueprint = Blueprint("scans", __name__)


@blueprint.route("/scan", methods=["GET", "POST"])
@role_required("administrator", "security_analyst")
def scan():
    if request.method == "POST":
        target = request.form.get("target", "")
        mode = request.form.get("mode", "quick")
        if mode not in {"quick", "deep"}:
            mode = "quick"
        try:
            target = validate_target(target)
            user = current_user()
            scopes = list_scopes(None if user["role"] == "administrator" else user["id"])
            scope = authorize_target(target, scopes)
        except ValueError as error:
            return render_template("scan.html", error=str(error), target=target), 400
        scan_id = create_scan(target, mode, current_user()["id"], scope["id"])
        audit_event(current_user()["id"], "scan_initiated", "scan", str(scan_id), "success", f"target={target}")
        return redirect(url_for("scans.results", scan_id=scan_id))
    return render_template("scan.html")


@blueprint.post("/import")
@role_required("administrator", "security_analyst")
def import_report():
    uploaded = request.files.get("report")
    if not uploaded or not uploaded.filename.lower().endswith(".xml"):
        return render_template("error.html", error="Only XML reports are supported."), 400
    content = uploaded.stream.read(current_app.config["UPLOAD_MAX_BYTES"] + 1)
    if len(content) > current_app.config["UPLOAD_MAX_BYTES"] or not content.lstrip().startswith(b"<"):
        return render_template("error.html", error="The uploaded file is not a valid XML report."), 400
    from importers import validate_xml_bytes
    try:
        validate_xml_bytes(content)
        with NamedTemporaryFile(mode="wb", suffix=".xml", dir=Path(current_app.root_path) / "instance", delete=False) as temporary:
            temporary.write(content)
            temp_path = Path(temporary.name)
        source, findings = parse_security_report(temp_path)
        if not findings:
            raise ValueError("No supported report entries")
        target = validate_target(request.form.get("target") or str(findings[0]["host"]))
        user = current_user()
        rules = list_scopes(None if user["role"] == "administrator" else user["id"])
        selected = authorize_target(target, rules, resolve_dns=False)
        validate_inventory(findings, [selected])
        import_scan(source, target, findings, user["id"])
        audit_event(user["id"], "scan_imported", "scan", None, "success", source)
    except (ValueError, OSError, RuntimeError) as error:
        return render_template("error.html", error=str(error)), 400
    finally:
        if "temp_path" in locals():
            temp_path.unlink(missing_ok=True)
    return redirect(url_for("main.dashboard"))


@blueprint.get("/results/<int:scan_id>")
@login_required
def results(scan_id: int):
    scan_data = get_scan(scan_id)
    if scan_data is None or not can_access_scan(scan_data):
        abort(404)
    return render_template("results.html", scan=scan_data)


@blueprint.get("/api/scans/<int:scan_id>")
@login_required
def scan_api(scan_id: int):
    scan_data = get_scan(scan_id)
    if scan_data and not can_access_scan(scan_data):
        scan_data = None
    return (
        (jsonify(scan_data), 200)
        if scan_data
        else (jsonify({"error": "Scan not found"}), 404)
    )


@blueprint.post("/api/scans/<int:scan_id>/cancel")
@role_required("administrator", "security_analyst")
def cancel_scan(scan_id: int):
    scan_data = get_scan(scan_id)
    if scan_data is None or not can_access_scan(scan_data):
        abort(404)
    if not request_job_cancel(scan_id):
        return jsonify({"error": "Scan is not cancellable"}), 409
    return jsonify({"scan_id": scan_id, "status": "cancelled", "job": get_job_for_scan(scan_id)})


@blueprint.post("/api/scans/<int:scan_id>/retry")
@role_required("administrator", "security_analyst")
def retry_scan(scan_id: int):
    source = get_scan(scan_id)
    if source is None or not can_access_scan(source):
        abort(404)
    if source["status"] not in {"failed", "cancelled"}:
        return jsonify({"error": "Only failed or cancelled scans can be retried"}), 409
    user = current_user()
    if source["mode"] not in {"quick", "deep"}:
        return jsonify({"error": "Only assessment jobs can be retried"}), 409
    scopes = list_scopes(None if user["role"] == "administrator" else user["id"])
    try:
        authorize_target(validate_target(source["target"]),
                         [rule for rule in scopes if rule["id"] == source.get("scope_id")])
    except ValueError as error:
        return jsonify({"error": str(error)}), 403
    new_scan_id = create_scan(source["target"], source["mode"], user["id"], source.get("scope_id"))
    audit_event(user["id"], "scan_retried", "scan", str(new_scan_id), "success", f"source_scan={scan_id}")
    return jsonify({"scan_id": new_scan_id, "status": "queued"}), 201


@blueprint.get("/api/scan-queue")
@role_required("administrator", "security_analyst")
def scan_queue_api():
    user = current_user()
    jobs = list_jobs()
    if user["role"] != "administrator":
        jobs = [job for job in jobs if job["owner_id"] == user["id"]]
    return jsonify(jobs)


@blueprint.get("/api/scans")
@login_required
def scans_api():
    user = current_user()
    return jsonify(db_list_scans(request.args.get("limit", 100, type=int), None if user["role"] == "administrator" else user["id"]))


@blueprint.get("/api/scans/<int:first_id>/comparison/<int:second_id>")
@login_required
def scan_comparison_api(first_id: int, second_id: int):
    first, second = get_scan(first_id), get_scan(second_id)
    if not first or not second or not can_access_scan(first) or not can_access_scan(second):
        abort(404)
    return jsonify(compare_scans(first_id, second_id))


@blueprint.get("/api/scans/<int:scan_id>/export.csv")
@login_required
def scan_csv_export(scan_id: int):
    scan_data = get_scan(scan_id)
    if scan_data is None or not can_access_scan(scan_data):
        abort(404)
    return Response(findings_csv(scan_data["findings"]), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}.csv"})


@blueprint.get("/api/scans/<int:scan_id>/export.json")
@login_required
def scan_json_export(scan_id: int):
    scan_data = get_scan(scan_id)
    if scan_data is None or not can_access_scan(scan_data):
        abort(404)
    return Response(findings_json(scan_data["findings"]), mimetype="application/json", headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}.json"})


@blueprint.get("/reports/<int:scan_id>")
@login_required
def report(scan_id: int):
    scan_data = get_scan(scan_id)
    if scan_data is None or not can_access_scan(scan_data):
        abort(404)
    return send_file(
        download_report(scan_data),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"scan-{scan_id}.pdf",
    )
