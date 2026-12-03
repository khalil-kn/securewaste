"""Application factory of the cloud metadata API."""

from __future__ import annotations

from collections.abc import Mapping

from flask import Flask, jsonify

from cloud_api.audit import init_audit
from cloud_api.auth import Credential, init_auth
from cloud_api.config import Settings
from cloud_api.routes import bp
from cloud_api.routes_audit import bp as audit_bp
from cloud_api.routes_credentials import bp as credentials_bp
from cloud_api.routes_policy import bp as policy_bp

# The body of a scan event is metadata only, so it is tiny. Anything larger is refused.
MAX_REQUEST_BYTES = 8 * 1024


def create_app(
    settings: Settings | None = None,
    credentials: Mapping[str, Credential] | None = None,
) -> Flask:
    """Build the Flask application of the cloud API.

    `credentials` (token-hash -> Credential) is meant for tests. In production leave it
    unset and the credentials are read from `CLOUD_API_CREDENTIALS` by `init_auth`,
    which fails fast on a malformed list.
    """
    settings = settings or Settings.from_env()
    app = Flask(__name__)
    app.config.update(
        MAX_CONTENT_LENGTH=MAX_REQUEST_BYTES,
        CLOUD_DATABASE_URL=settings.database_url,
        CLOUD_AUTH_MODE=settings.auth_mode,
    )
    if credentials is not None:
        app.config["CLOUD_API_CREDENTIALS"] = dict(credentials)
    init_auth(app)  # must run after app.config.update, before serving requests
    init_audit(app)
    app.register_blueprint(bp)
    app.register_blueprint(credentials_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(policy_bp)

    @app.after_request
    def prevent_response_caching(response):
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(413)
    def payload_too_large(_error):
        return jsonify({"error": "payload_too_large", "message": "the request body is too large"}), 413

    @app.errorhandler(503)
    def service_unavailable(_error):
        return jsonify(
            {
                "error": "database_unavailable",
                "message": "the service is temporarily unavailable",
            }
        ), 503

    return app
