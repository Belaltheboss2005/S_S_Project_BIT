"""SecureShop application factory. Owner: Member 1 (project skeleton)."""
import os

from flask import Flask, render_template

import db
from administration import admin
from cart import cart
from catalog import catalog
from commerce import marketing, orders
from config import Config
from identity import account, auth, google_login, mfa, passkeys
from services import mailer


def create_app(config_overrides=None):
    app = Flask(__name__, instance_relative_config=False)
    app.config.from_object(Config)
    if config_overrides:
        app.config.update(config_overrides)

    # Auth cookie gets the __Host- prefix when served over HTTPS: browsers then refuse to
    # accept it from subdomains or without the Secure flag.
    app.config["AUTH_COOKIE_NAME"] = "__Host-sid" if app.config["SESSION_COOKIE_SECURE"] else "sid"

    if os.environ.get("BEHIND_PROXY") == "1":
        # Only enable behind a reverse proxy you control, otherwise X-Forwarded-For is spoofable.
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)

    db.init_app(app)
    mailer.init_app(app)
    for module in (auth, mfa, passkeys, google_login, catalog, cart, marketing, orders, account, admin):
        app.register_blueprint(module.bp)

    @app.template_filter("money")
    def money(cents):
        return f"${cents / 100:,.2f}"

    @app.template_filter("ts")
    def ts(epoch):
        from datetime import datetime, timezone
        return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    @app.context_processor
    def inject_cart_count():
        from flask import session
        return {"cart_count": sum(session.get("cart", {}).values())}

    # Browser-side defences. The CSP is the second line against XSS: even if a script tag ever
    # slipped into a page, the browser refuses to run anything that is not a file from our own
    # origin (no inline scripts, no inline styles, no third-party scripts).
    CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
           "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
           "frame-ancestors 'none'; form-action 'self'")

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if app.config["SESSION_COOKIE_SECURE"]:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    @app.errorhandler(400)
    def bad_request(_e):
        return render_template("error.html", code=400, message="That request could not be understood."), 400

    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("error.html", code=403, message="You do not have permission to view this page."), 403

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("error.html", code=404, message="We could not find that page."), 404

    @app.errorhandler(413)
    def too_large(_e):
        return render_template("error.html", code=413, message="That request was too large."), 413

    @app.errorhandler(500)
    def server_error(_e):
        return render_template("error.html", code=500, message="Something went wrong on our side. Please try again."), 500

    return app


if __name__ == "__main__":
    app = create_app()
    if not os.path.exists(app.config["DATABASE"]):
        with app.app_context():
            db.init_db()
    # debug=False: the Werkzeug debugger allows code execution and must never be exposed.
    app.run(host="localhost", port=5000, debug=False)
