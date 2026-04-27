# app.py
# -------------------------------------------------------
# Main Application Entry Point
# Improved with better config, security, and structure
# -------------------------------------------------------

import os
from flask import Flask, render_template, session, redirect, url_for


def create_app():
    app = Flask(__name__)

    # ── Secure Configuration ─────────────────────────────
    app.config['SECRET_KEY'] = os.environ.get(
        'SECRET_KEY',
        os.urandom(24)  # safer default than hardcoded string
    )

    app.config['UPLOAD_FOLDER'] = os.path.join(os.getcwd(), 'uploads')
    app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16 MB

    # Security Headers (basic hardening)
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

    # ── Ensure Required Folders Exist ─────────────────────
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    os.makedirs(os.path.join(os.getcwd(), 'logs'), exist_ok=True)

    # ── Register Blueprints ──────────────────────────────
    from auth import auth_bp
    from files import files_bp
    from admin import admin_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(files_bp)
    app.register_blueprint(admin_bp)

    # ── Dashboard Route ──────────────────────────────────
    @app.route('/')
    def dashboard():
        if 'user_id' not in session:
            return redirect(url_for('auth.login'))

        return render_template(
            'dashboard.html',
            username=session.get('username'),
            role=session.get('role')
        )

    # ── Error Handlers (IMPORTANT) ───────────────────────
    @app.errorhandler(403)
    def forbidden(e):
        return render_template('error.html', message="Access Forbidden"), 403

    @app.errorhandler(404)
    def not_found(e):
        return render_template('error.html', message="Page Not Found"), 404

    @app.errorhandler(500)
    def server_error(e):
        return render_template('error.html', message="Internal Server Error"), 500

    return app


# ── Run App ─────────────────────────────────────────────
if __name__ == '__main__':
    app = create_app()

    # Debug only in development
    debug_mode = os.environ.get('FLASK_DEBUG', 'True') == 'True'

    app.run(
        host='0.0.0.0',
        port=5000,
        debug=debug_mode
    )