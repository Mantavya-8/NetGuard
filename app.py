from __future__ import annotations

import os
import secrets
from concurrent.futures import ThreadPoolExecutor
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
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

from database import (
    create_scan,
    create_user,
    dashboard_stats,
    get_scan,
    get_user,
    import_scan,
    init_db,
    list_scans,
    user_count,
)
from importers import parse_security_report
from report_generator import write_report
from scanner import execute_scan, validate_target

BASE_DIR = Path(__file__).resolve().parent
app = Flask(__name__)
app.secret_key = os.environ.get("NETGUARD_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("NETGUARD_SECURE_COOKIE") == "1",
)
executor = ThreadPoolExecutor(max_workers=2)
init_db()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


@app.route("/setup", methods=["GET", "POST"])
def setup():
    if user_count():
        return redirect(url_for("login"))
    if request.method == "POST":
        username, password = request.form.get("username", "").strip(), request.form.get(
            "password", ""
        )
        if len(username) < 3 or len(password) < 10:
            return render_template(
                "setup.html",
                error="Username must be 3+ characters and password must be 10+ characters.",
            )
        create_user(username, generate_password_hash(password))
        return redirect(url_for("login"))
    return render_template("setup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = get_user(request.form.get("username", "").strip())
        if user and check_password_hash(
            user["password_hash"], request.form.get("password", "")
        ):
            session["user_id"], session["username"] = user["id"], user["username"]
            return redirect(request.args.get("next") or url_for("dashboard"))
        return render_template("login.html", error="Invalid username or password."), 401
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirmation = request.form.get("confirmation", "")
        if len(username) < 3 or len(password) < 10:
            return (
                render_template(
                    "register.html",
                    error="Username must be 3+ characters and password must be 10+ characters.",
                ),
                400,
            )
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
        create_user(username, generate_password_hash(password))
        return redirect(url_for("login", registered="1"))
    return render_template("register.html")


@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.get("/")
@login_required
def index():
    return redirect(url_for("dashboard"))


@app.get("/dashboard")
@login_required
def dashboard():
    scans = list_scans(50)
    risk = dashboard_stats()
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
        username=session.get("username"),
    )


@app.route("/scan", methods=["GET", "POST"])
@login_required
def scan():
    if request.method == "POST":
        target = request.form.get("target", "")
        mode = request.form.get("mode", "quick")
        if mode not in {"quick", "deep"}:
            mode = "quick"
        try:
            target = validate_target(target)
        except ValueError as error:
            return render_template("scan.html", error=str(error), target=target), 400
        scan_id = create_scan(target, mode)
        executor.submit(execute_scan, scan_id, target, mode)
        return redirect(url_for("results", scan_id=scan_id))
    return render_template("scan.html")


@app.post("/import")
@login_required
def import_report():
    uploaded = request.files.get("report")
    if not uploaded or not uploaded.filename.lower().endswith(".xml"):
        return redirect(url_for("dashboard"))
    temp_path = BASE_DIR / "instance" / "uploaded-report.xml"
    uploaded.save(temp_path)
    source, findings = parse_security_report(temp_path)
    target = request.form.get("target", source)
    import_scan(source, target, findings)
    temp_path.unlink(missing_ok=True)
    return redirect(url_for("dashboard"))


@app.get("/results/<int:scan_id>")
@login_required
def results(scan_id: int):
    scan_data = get_scan(scan_id)
    if scan_data is None:
        abort(404)
    return render_template("results.html", scan=scan_data)


@app.get("/api/scans/<int:scan_id>")
@login_required
def scan_api(scan_id: int):
    scan_data = get_scan(scan_id)
    return (
        (jsonify(scan_data), 200)
        if scan_data
        else (jsonify({"error": "Scan not found"}), 404)
    )


@app.get("/reports/<int:scan_id>")
@login_required
def report(scan_id: int):
    scan_data = get_scan(scan_id)
    if scan_data is None:
        abort(404)
    return send_file(
        write_report(scan_data, BASE_DIR / "reports"),
        as_attachment=True,
        download_name=f"scan-{scan_id}.pdf",
    )


if __name__ == "__main__":
    app.run(debug=os.environ.get("NETGUARD_DEBUG") == "1")
