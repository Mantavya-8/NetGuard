from __future__ import annotations

import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from config import Settings
from database import (
    create_scan,
    create_scope,
    create_user_with_role,
    dashboard_stats,
    dashboard_metrics,
    get_scan,
    get_scope,
    get_job_for_scan,
    get_user,
    get_user_by_id,
    import_scan,
    init_db,
    list_scans as db_list_scans,
    list_scopes,
    list_jobs,
    list_users,
    list_scans,
    update_user_role,
    request_job_cancel,
    compare_scans,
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
    user_count,
)
from importers import parse_security_report
from report_generator import write_report
from scope import authorize_target, normalize_scope
from security import (
    MIN_PASSWORD_LENGTH,
    can_access_scan,
    clear_login_failures,
    csrf_token,
    current_user,
    login_is_limited,
    login_required,
    record_login_failure,
    role_required,
    safe_next_url,
    validate_csrf,
    validate_password,
)
from scanner import execute_scan, validate_target
from worker import ScanWorker
from assessment import assess_url
from exports import findings_csv, findings_json
from scheduler import next_execution
from scheduler import ScheduleRunner

BASE_DIR = Path(__file__).resolve().parent
settings = Settings.from_env(BASE_DIR)
app = Flask(__name__)
app.secret_key = settings.secret_key
app.config.update(
    ENVIRONMENT=settings.environment,
    MAX_CONTENT_LENGTH=settings.max_content_length,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=settings.secure_cookie,
    PERMANENT_SESSION_LIFETIME=settings.session_lifetime,
    LOGIN_ATTEMPT_LIMIT=settings.login_attempt_limit,
    LOGIN_WINDOW_SECONDS=settings.login_window_seconds,
    UPLOAD_MAX_BYTES=settings.upload_max_bytes,
)
# Kept as a no-op compatibility shim for older integrations that patched the
# previous executor in tests. Scan execution itself is now database-backed.
class _LegacyExecutor:
    def submit(self, *_args, **_kwargs):
        return None


executor = _LegacyExecutor()
worker = ScanWorker()
schedule_runner = ScheduleRunner()
init_db()
app.extensions["get_user"] = get_user_by_id


@app.before_request
def protect_state_changes():
    validate_csrf()


@app.after_request
def add_security_headers(response: Response) -> Response:
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "style-src-attr 'unsafe-inline'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


@app.context_processor
def security_context():
    return {
        "csrf_token": csrf_token,
        "current_user": current_user(),
        "min_password_length": MIN_PASSWORD_LENGTH,
        "public_registration_enabled": os.environ.get("NETGUARD_ALLOW_PUBLIC_REGISTRATION") == "1",
    }


@app.errorhandler(413)
def request_too_large(_error):
    return render_template("error.html", error="The uploaded request is too large."), 413


@app.errorhandler(500)
def internal_error(_error):
    return render_template("error.html", error="An unexpected application error occurred."), 500


@app.route("/setup", methods=["GET", "POST"])
def setup():
    if user_count():
        return redirect(url_for("login"))
    if request.method == "POST":
        username, password = request.form.get("username", "").strip(), request.form.get(
            "password", ""
        )
        try:
            if len(username) < 3:
                raise ValueError("Username must be at least 3 characters.")
            validate_password(password)
        except ValueError as error:
            return render_template("setup.html", error=str(error)), 400
        create_user_with_role(username, generate_password_hash(password), "administrator")
        return redirect(url_for("login"))
    return render_template("setup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    key = f"{request.remote_addr}:{request.form.get('username', '').strip().lower()}"
    if request.method == "POST":
        if login_is_limited(key):
            return render_template("login.html", error="Too many failed attempts. Try again later."), 429
        user = get_user(request.form.get("username", "").strip())
        if user and check_password_hash(
            user["password_hash"], request.form.get("password", "")
        ):
            clear_login_failures(key)
            session.clear()
            session.permanent = True
            session["user_id"], session["username"] = user["id"], user["username"]
            audit_event(user["id"], "authentication", "user", str(user["id"]), "success", "login")
            return redirect(safe_next_url(request.args.get("next")))
        record_login_failure(key)
        audit_event(None, "authentication", "user", None, "denied", "login failure")
        return render_template("login.html", error="Invalid username or password."), 401
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if os.environ.get("NETGUARD_ALLOW_PUBLIC_REGISTRATION") != "1":
        abort(404)
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirmation = request.form.get("confirmation", "")
        try:
            if len(username) < 3:
                raise ValueError("Username must be at least 3 characters.")
            validate_password(password)
        except ValueError as error:
            return render_template("register.html", error=str(error)), 400
        if password != confirmation:
            return (
                render_template("register.html", error="Passwords do not match."),
                400,
            )
        if get_user(username):
            return (
                render_template(
                    "register.html", error="That username is already in use."
                ),
                409,
            )
        create_user_with_role(username, generate_password_hash(password), "viewer")
        return redirect(url_for("login", registered="1"))
    return render_template("register.html")


@app.post("/logout")
def logout():
    if session.get("user_id"):
        audit_event(session.get("user_id"), "authentication", "user", str(session.get("user_id")), "success", "logout")
    session.clear()
    return redirect(url_for("login"))


@app.get("/")
@login_required
def index():
    return redirect(url_for("dashboard"))


@app.get("/healthz")
def healthz():
    return jsonify({"status": "ok", "database": "ok", "worker": bool(worker._thread and worker._thread.is_alive())})


@app.get("/dashboard")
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


@app.get("/workspace/<view>")
@login_required
def workspace(view: str):
    definition = WORKSPACE_VIEWS.get(view)
    user = current_user()
    if definition is None:
        abort(404)
    if user["role"] not in definition["roles"]:
        abort(403)
    return render_template("workspace.html", view=view, view_label=definition["label"], user=user, workspace_views=WORKSPACE_VIEWS)


@app.route("/scan", methods=["GET", "POST"])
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
        return redirect(url_for("results", scan_id=scan_id))
    return render_template("scan.html")


@app.post("/import")
@role_required("administrator", "security_analyst")
def import_report():
    uploaded = request.files.get("report")
    if not uploaded or not uploaded.filename.lower().endswith(".xml"):
        return render_template("error.html", error="Only XML reports are supported."), 400
    content = uploaded.stream.read(app.config["UPLOAD_MAX_BYTES"] + 1)
    if len(content) > app.config["UPLOAD_MAX_BYTES"] or not content.lstrip().startswith(b"<"):
        return render_template("error.html", error="The uploaded file is not a valid XML report."), 400
    from importers import validate_xml_bytes
    try:
        validate_xml_bytes(content)
        with NamedTemporaryFile(mode="wb", suffix=".xml", dir=BASE_DIR / "instance", delete=False) as temporary:
            temporary.write(content)
            temp_path = Path(temporary.name)
        source, findings = parse_security_report(temp_path)
        target = validate_target(request.form.get("target", source))
        user = current_user()
        authorize_target(target, list_scopes(None if user["role"] == "administrator" else user["id"]))
        import_scan(source, target, findings, user["id"])
        audit_event(user["id"], "scan_imported", "scan", None, "success", source)
    except (ValueError, OSError, RuntimeError) as error:
        return render_template("error.html", error=str(error)), 400
    finally:
        if "temp_path" in locals():
            temp_path.unlink(missing_ok=True)
    return redirect(url_for("dashboard"))


@app.get("/results/<int:scan_id>")
@login_required
def results(scan_id: int):
    scan_data = get_scan(scan_id)
    if scan_data is None or not can_access_scan(scan_data):
        abort(404)
    return render_template("results.html", scan=scan_data)


@app.get("/api/scans/<int:scan_id>")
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


@app.post("/api/scans/<int:scan_id>/cancel")
@role_required("administrator", "security_analyst")
def cancel_scan(scan_id: int):
    scan_data = get_scan(scan_id)
    if scan_data is None or not can_access_scan(scan_data):
        abort(404)
    if not request_job_cancel(scan_id):
        return jsonify({"error": "Scan is not cancellable"}), 409
    return jsonify({"scan_id": scan_id, "status": "cancelled", "job": get_job_for_scan(scan_id)})


@app.post("/api/scans/<int:scan_id>/retry")
@role_required("administrator", "security_analyst")
def retry_scan(scan_id: int):
    source = get_scan(scan_id)
    if source is None or not can_access_scan(source):
        abort(404)
    if source["status"] not in {"failed", "cancelled"}:
        return jsonify({"error": "Only failed or cancelled scans can be retried"}), 409
    user = current_user()
    new_scan_id = create_scan(source["target"], source["mode"], user["id"], source.get("scope_id"))
    audit_event(user["id"], "scan_retried", "scan", str(new_scan_id), "success", f"source_scan={scan_id}")
    return jsonify({"scan_id": new_scan_id, "status": "queued"}), 201


@app.get("/api/scan-queue")
@role_required("administrator", "security_analyst")
def scan_queue_api():
    user = current_user()
    jobs = list_jobs()
    if user["role"] != "administrator":
        jobs = [job for job in jobs if job["owner_id"] == user["id"]]
    return jsonify(jobs)


@app.get("/api/scans")
@login_required
def scans_api():
    user = current_user()
    return jsonify(db_list_scans(request.args.get("limit", 100, type=int), None if user["role"] == "administrator" else user["id"]))


@app.get("/api/assets")
@login_required
def assets_api():
    user = current_user()
    owner_id = None if user["role"] == "administrator" else user["id"]
    return jsonify(list_assets(request.args.get("limit", 100, type=int), request.args.get("search", ""), owner_id))


@app.post("/api/assets/<int:asset_id>")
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


@app.get("/api/vulnerabilities")
@login_required
def vulnerabilities_api():
    user = current_user()
    owner_id = None if user["role"] == "administrator" else user["id"]
    return jsonify(list_finding_records(request.args.get("limit", 100, type=int), request.args.get("status"), owner_id))


@app.post("/api/vulnerabilities/<int:record_id>/status")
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


@app.get("/api/scans/<int:first_id>/comparison/<int:second_id>")
@login_required
def scan_comparison_api(first_id: int, second_id: int):
    first, second = get_scan(first_id), get_scan(second_id)
    if not first or not second or not can_access_scan(first) or not can_access_scan(second):
        abort(404)
    return jsonify(compare_scans(first_id, second_id))


@app.get("/api/scans/<int:scan_id>/export.csv")
@login_required
def scan_csv_export(scan_id: int):
    scan_data = get_scan(scan_id)
    if scan_data is None or not can_access_scan(scan_data):
        abort(404)
    return Response(findings_csv(scan_data["findings"]), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}.csv"})


@app.get("/api/scans/<int:scan_id>/export.json")
@login_required
def scan_json_export(scan_id: int):
    scan_data = get_scan(scan_id)
    if scan_data is None or not can_access_scan(scan_data):
        abort(404)
    return Response(findings_json(scan_data["findings"]), mimetype="application/json", headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}.json"})


@app.post("/api/assess-url")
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


@app.route("/api/schedules", methods=["GET", "POST"])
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


@app.get("/api/notifications")
@login_required
def notifications_api():
    return jsonify(list_notifications(current_user()["id"], request.args.get("unread") == "1"))


@app.get("/api/risk")
@login_required
def risk_api():
    user = current_user()
    owner_id = None if user["role"] == "administrator" else user["id"]
    return jsonify(list_risk_assessments(request.args.get("limit", 100, type=int), owner_id))


@app.get("/api/audit")
@role_required("administrator")
def audit_api():
    return jsonify(list_audit_events(request.args.get("limit", 100, type=int)))


@app.get("/api/remediation/metrics")
@login_required
def remediation_metrics_api():
    user = current_user()
    return jsonify(remediation_metrics(None if user["role"] == "administrator" else user["id"]))


@app.get("/api/remediation")
@login_required
def remediation_list_api():
    user = current_user()
    return jsonify(list_remediation_tasks(request.args.get("limit", 100, type=int), None if user["role"] == "administrator" else user["id"]))


@app.post("/api/remediation")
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


@app.post("/api/remediation/<int:task_id>")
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


@app.get("/reports/<int:scan_id>")
@login_required
def report(scan_id: int):
    scan_data = get_scan(scan_id)
    if scan_data is None or not can_access_scan(scan_data):
        abort(404)
    return send_file(
        write_report(scan_data, BASE_DIR / "reports"),
        as_attachment=True,
        download_name=f"scan-{scan_id}.pdf",
    )


@app.route("/scopes", methods=["GET", "POST"])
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
            return redirect(url_for("scopes"))
        except (ValueError, TypeError) as error:
            return render_template("scopes.html", scopes=list_scopes(), error=str(error)), 400
    return render_template("scopes.html", scopes=list_scopes())


@app.route("/users", methods=["GET", "POST"])
@role_required("administrator")
def users():
    if request.method == "POST":
        try:
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            role = request.form.get("role", "viewer")
            if len(username) < 3:
                raise ValueError("Username must be at least 3 characters.")
            validate_password(password)
            if password != request.form.get("confirmation", ""):
                raise ValueError("Passwords do not match.")
            create_user_with_role(username, generate_password_hash(password), role)
        except (ValueError, TypeError) as error:
            return render_template("users.html", users=list_users(), error=str(error)), 400
        return redirect(url_for("users"))
    return render_template("users.html", users=list_users())


@app.post("/users/<int:user_id>/role")
@role_required("administrator")
def user_role(user_id: int):
    role = request.form.get("role", "")
    update_user_role(user_id, role)
    return redirect(url_for("users"))


if __name__ == "__main__":
    worker.start()
    import threading
    threading.Thread(target=schedule_runner.run, name="netguard-scheduler", daemon=True).start()
    app.run(debug=settings.debug)
