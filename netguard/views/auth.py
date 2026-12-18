from __future__ import annotations

import os

from flask import (
    Blueprint,
    abort,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from database.users import bootstrap_admin, register_viewer
from database import (
    create_user_with_role,
    get_user,
    list_users,
    update_user_role,
    audit_event,
    user_count,
)

from ..security import (
    clear_login_failures,
    login_is_limited,
    record_login_failure,
    role_required,
    safe_next_url,
    validate_password,
)

blueprint = Blueprint("auth", __name__)


@blueprint.route("/setup", methods=["GET", "POST"])
def setup():
    if user_count():
        return redirect(url_for("auth.login"))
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
        bootstrap_admin(username, generate_password_hash(password))
        return redirect(url_for("auth.login"))
    return render_template("setup.html")


@blueprint.route("/login", methods=["GET", "POST"])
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


@blueprint.route("/register", methods=["GET", "POST"])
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
        if not register_viewer(username, generate_password_hash(password)):
            return redirect(url_for("auth.setup"))
        return redirect(url_for("auth.login", registered="1"))
    return render_template("register.html")


@blueprint.post("/logout")
def logout():
    if session.get("user_id"):
        audit_event(session.get("user_id"), "authentication", "user", str(session.get("user_id")), "success", "logout")
    session.clear()
    return redirect(url_for("auth.login"))


@blueprint.route("/users", methods=["GET", "POST"])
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
        return redirect(url_for("auth.users"))
    return render_template("users.html", users=list_users())


@blueprint.post("/users/<int:user_id>/role")
@role_required("administrator")
def user_role(user_id: int):
    role = request.form.get("role", "")
    try:
        update_user_role(user_id, role)
    except ValueError as error:
        return render_template("users.html", users=list_users(), error=str(error)), 400
    return redirect(url_for("auth.users"))
