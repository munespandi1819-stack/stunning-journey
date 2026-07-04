"""Authentication routes: register, login and logout.

Implements session-based authentication via Flask-Login. Passwords are hashed
by the :class:`~models.user.User` model; this layer only orchestrates the
request/response flow and audit logging.
"""

from datetime import datetime

from flask import (
    Blueprint,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user, login_required, login_user, logout_user

from forms import LoginForm, RegistrationForm
from models import User, db
from utils.helpers import log_activity

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Create a new user account.

    The very first account created is promoted to ``admin`` automatically so
    a fresh install always has an administrator.
    """
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    form = RegistrationForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        email = form.email.data.strip().lower()

        if User.query.filter_by(username=username).first():
            flash("That username is already taken.", "danger")
        elif User.query.filter_by(email=email).first():
            flash("That email is already registered.", "danger")
        else:
            # First user becomes the administrator.
            role = "admin" if User.query.count() == 0 else "user"
            user = User(username=username, email=email, role=role)
            user.set_password(form.password.data)
            db.session.add(user)
            db.session.commit()
            log_activity("register", f"New account: {username}", user=user)
            flash("Account created. Please sign in.", "success")
            return redirect(url_for("auth.login"))

    return render_template("register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate a user and start a session."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    form = LoginForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(form.password.data):
            login_user(user, remember=form.remember.data)
            user.last_login = datetime.utcnow()
            db.session.commit()
            log_activity("login", f"{username} signed in", user=user)

            # Honour a safe ``next`` redirect target only.
            next_page = request.args.get("next")
            if next_page and next_page.startswith("/"):
                return redirect(next_page)
            return redirect(url_for("dashboard.index"))
        flash("Invalid username or password.", "danger")

    return render_template("login.html", form=form)


@auth_bp.route("/logout")
@login_required
def logout():
    """End the current session."""
    log_activity("logout", f"{current_user.username} signed out")
    logout_user()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))
