"""Application entry point and factory.

Creates and configures the Flask application, wires up extensions
(SQLAlchemy, Flask-Login, CSRF), registers blueprints and error handlers, and
exposes a CLI-friendly ``create_app`` factory used by both ``flask run`` and
the ``__main__`` block below.
"""

import os

from flask import Flask, jsonify, render_template, request
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect

from config import config_by_name
from models import User, db
from utils.helpers import (
    format_datetime,
    quantum_badge_class,
    risk_badge_class,
)

# Extension singletons initialised inside the factory.
login_manager = LoginManager()
csrf = CSRFProtect()


def create_app(config_name=None):
    """Build and return a configured Flask application instance."""
    config_name = config_name or os.environ.get("FLASK_CONFIG", "default")

    app = Flask(__name__, instance_relative_config=False)
    app.config.from_object(config_by_name[config_name])
    config_by_name[config_name].init_app(app)

    # --- Extensions ----------------------------------------------------
    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "info"

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    # --- Blueprints ----------------------------------------------------
    from routes import (
        admin_bp,
        auth_bp,
        dashboard_bp,
        report_bp,
        scanner_bp,
    )

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(scanner_bp)
    app.register_blueprint(report_bp)
    app.register_blueprint(admin_bp)

    # The JSON scan API is designed for programmatic clients that authenticate
    # via the session cookie but cannot easily supply a form CSRF token, so it
    # is exempted from CSRF protection. All HTML form POSTs remain protected.
    csrf.exempt(app.view_functions["scanner.api_scan"])

    # --- Jinja helpers -------------------------------------------------
    app.jinja_env.filters["risk_badge"] = risk_badge_class
    app.jinja_env.filters["quantum_badge"] = quantum_badge_class
    app.jinja_env.filters["datetime"] = format_datetime

    # --- Error handlers ------------------------------------------------
    register_error_handlers(app)

    # --- Database bootstrap -------------------------------------------
    with app.app_context():
        db.create_all()

    return app


def register_error_handlers(app):
    """Attach JSON/HTML aware error handlers to *app*."""

    def wants_json():
        return request.path.startswith("/api/") or request.is_json

    @app.errorhandler(400)
    def bad_request(err):  # noqa: ANN001
        if wants_json():
            return jsonify({"error": "Bad request"}), 400
        return render_template("error.html", code=400, message="Bad request"), 400

    @app.errorhandler(401)
    def unauthorized(err):  # noqa: ANN001
        if wants_json():
            return jsonify({"error": "Authentication required"}), 401
        return render_template("error.html", code=401, message="Authentication required"), 401

    @app.errorhandler(403)
    def forbidden(err):  # noqa: ANN001
        if wants_json():
            return jsonify({"error": "Forbidden"}), 403
        return render_template("error.html", code=403, message="Forbidden"), 403

    @app.errorhandler(404)
    def not_found(err):  # noqa: ANN001
        if wants_json():
            return jsonify({"error": "Not found"}), 404
        return render_template("error.html", code=404, message="Page not found"), 404

    @app.errorhandler(500)
    def server_error(err):  # noqa: ANN001
        db.session.rollback()
        if wants_json():
            return jsonify({"error": "Internal server error"}), 500
        return render_template("error.html", code=500, message="Internal server error"), 500


# A module-level app so ``flask run`` and WSGI servers can discover it.
app = create_app()


if __name__ == "__main__":
    # Bind to all interfaces for container/VM friendliness in development.
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=app.config.get("DEBUG", False))
