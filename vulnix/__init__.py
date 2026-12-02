"""VULNIX Flask application factory."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional

from flask import Flask, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

import config
from vulnix.database import init_db
from vulnix.routes import bp
from vulnix.security import apply_security_headers, get_or_create_csrf_token

logger = logging.getLogger("vulnix")


def _configure_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def create_app(test_config: Optional[Dict[str, Any]] = None) -> Flask:
    """Create and configure the VULNIX Flask application."""
    _configure_logging()
    root_dir = Path(__file__).resolve().parent.parent

    app = Flask(
        __name__,
        template_folder=str(root_dir / "templates"),
        static_folder=str(root_dir / "static"),
    )

    cookie_secure_env = os.environ.get("VULNIX_COOKIE_SECURE")
    if cookie_secure_env is not None:
        cookie_secure = cookie_secure_env.lower() == "true"
    else:
        cookie_secure = config.IS_VERCEL

    app.config.update(
        SECRET_KEY=config.SECRET_KEY,
        DB_PATH=config.DB_PATH,
        MAX_CONTENT_LENGTH=32 * 1024,  # Reject oversized request bodies (32 KB)
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=cookie_secure,
        TEMPLATES_AUTO_RELOAD=False,
    )

    if test_config:
        app.config.update(test_config)

    if config.IS_SERVERLESS and not config.HAS_CONFIGURED_SECRET_KEY:
        logger.warning(
            "VULNIX_SECRET_KEY is not configured; sessions and CSRF tokens will not persist across serverless instances."
        )

    # Respect X-Forwarded-* headers behind Vercel's reverse proxy
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    init_db(db_path=app.config["DB_PATH"])

    @app.context_processor
    def inject_security_context():
        return {"csrf_token": get_or_create_csrf_token}

    @app.after_request
    def set_security_headers(response):
        return apply_security_headers(response)

    def _error_response(code: int, message: str):
        if request.path.startswith("/api/"):
            return jsonify({"error": message}), code
        return render_template("error.html", code=code, message=message), code

    @app.errorhandler(400)
    def bad_request(_err):
        return _error_response(400, "Bad request. Please verify your input and try again.")

    @app.errorhandler(403)
    def forbidden(_err):
        return _error_response(403, "Access or security validation check failed.")

    @app.errorhandler(404)
    def not_found(_err):
        return _error_response(404, "The requested scan report or page was not found.")

    @app.errorhandler(413)
    def payload_too_large(_err):
        return _error_response(413, "Request payload exceeds the allowed size limit.")

    @app.errorhandler(429)
    def rate_limited(_err):
        return _error_response(429, "Too many requests. Please slow down and try again shortly.")

    @app.errorhandler(500)
    def internal_error(_err):
        return _error_response(500, "An internal server error occurred. Please try again.")

    app.register_blueprint(bp)
    return app
