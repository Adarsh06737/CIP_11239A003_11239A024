# auth.py
# -------------------------------------------------------
# Authentication Blueprint: Register, Login, Logout
# Enhanced with security + structure improvements
# -------------------------------------------------------

import bcrypt
import time
from flask import (Blueprint, render_template, request,
                   redirect, url_for, session, flash)
from models import get_db_connection

auth_bp = Blueprint('auth', __name__)

# ── Brute Force Protection (simple) ─────────────────────
login_attempts = {}  # {ip: [timestamps]}


# ── Activity Logger ─────────────────────────────────────
def log_activity(user_id, action, detail='', status='SUCCESS'):
    ip_address = request.remote_addr

    conn = get_db_connection()
    try:
        conn.execute('''
            INSERT INTO activity_logs (user_id, action, detail, ip_address, status)
            VALUES (?, ?, ?, ?, ?)
        ''', (user_id, action, detail, ip_address, status))
        conn.commit()
    finally:
        conn.close()


# ── Password Helpers ────────────────────────────────────
def hash_password(password):
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode(), salt).decode()


def verify_password(password, hashed):
    return bcrypt.checkpw(password.encode(), hashed.encode())


# ── Rate Limiter ────────────────────────────────────────
def is_rate_limited(ip):
    """
    Blocks IP after 5 failed attempts in 60 seconds
    """
    now = time.time()
    attempts = login_attempts.get(ip, [])

    # Keep only last 60 seconds
    attempts = [t for t in attempts if now - t < 60]
    login_attempts[ip] = attempts

    return len(attempts) >= 5


def record_failed_attempt(ip):
    login_attempts.setdefault(ip, []).append(time.time())


# ════════════════════════════════════════════════════════
# ROUTE: Register
# ════════════════════════════════════════════════════════
@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email    = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm  = request.form.get('confirm_password', '')

        # ── Validation ───────────────────────────────────
        if not username or not email or not password:
            flash('All fields are required.', 'error')
            return render_template('register.html')

        if not (3 <= len(username) <= 20):
            flash('Username must be 3–20 characters.', 'error')
            return render_template('register.html')

        if len(password) < 8:
            flash('Password must be at least 8 characters.', 'error')
            return render_template('register.html')

        if password != confirm:
            flash('Passwords do not match.', 'error')
            return render_template('register.html')

        conn = get_db_connection()
        try:
            existing = conn.execute(
                'SELECT id FROM users WHERE username = ? OR email = ?',
                (username, email)
            ).fetchone()

            if existing:
                flash('Username or email already taken.', 'error')
                return render_template('register.html')

            hashed_pw = hash_password(password)

            conn.execute(
                'INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)',
                (username, email, hashed_pw, 'user')
            )
            conn.commit()

            new_user = conn.execute(
                'SELECT id FROM users WHERE username = ?', (username,)
            ).fetchone()

        finally:
            conn.close()

        log_activity(new_user['id'], 'REGISTER', f'New user: {username}')
        flash('Account created successfully! Please log in.', 'success')
        return redirect(url_for('auth.login'))

    return render_template('register.html')


# ════════════════════════════════════════════════════════
# ROUTE: Login
# ════════════════════════════════════════════════════════
@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        ip = request.remote_addr

        # ── Rate Limit Check ─────────────────────────────
        if is_rate_limited(ip):
            flash('Too many failed attempts. Try again later.', 'error')
            return render_template('login.html')

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not username or not password:
            flash('Please enter username and password.', 'error')
            return render_template('login.html')

        conn = get_db_connection()
        user = conn.execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()
        conn.close()

        if user and verify_password(password, user['password']):

            if not user['is_active']:
                log_activity(user['id'], 'LOGIN',
                             'Disabled account attempt', 'FAILURE')
                flash('Your account is disabled.', 'error')
                return render_template('login.html')

            # ── Session Fixation Protection ──────────────
            session.clear()
            session['user_id']  = user['id']
            session['username'] = user['username']
            session['role']     = user['role']

            # Reset failed attempts
            login_attempts.pop(ip, None)

            log_activity(user['id'], 'LOGIN', f'User logged in: {username}')
            flash(f'Welcome back, {username}!', 'success')
            return redirect(url_for('dashboard'))

        else:
            record_failed_attempt(ip)

            user_id = user['id'] if user else None
            log_activity(user_id, 'FAILED_LOGIN',
                         f'Failed attempt for: {username}', 'FAILURE')

            flash('Invalid username or password.', 'error')

    return render_template('login.html')


# ════════════════════════════════════════════════════════
# ROUTE: Logout
# ════════════════════════════════════════════════════════
@auth_bp.route('/logout')
def logout():
    user_id  = session.get('user_id')
    username = session.get('username')

    session.clear()

    log_activity(user_id, 'LOGOUT', f'User logged out: {username}')
    flash('You have been logged out.', 'info')

    return redirect(url_for('auth.login'))