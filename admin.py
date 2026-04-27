# admin.py
# -------------------------------------------------------
# Admin Blueprint: User management, file oversight, logs
# Enhanced with better security, structure, and stability
# -------------------------------------------------------

from flask import (Blueprint, render_template, session,
                   redirect, url_for, flash, abort, request)
from functools import wraps
from models import get_db_connection
from auth import log_activity

admin_bp = Blueprint('admin', __name__, url_prefix='/admin')


# ── Helper: Safe DB execution ────────────────────────────
def safe_query(query, params=(), fetchone=False):
    """
    Executes a query safely with auto connection handling.
    Prevents connection leaks.
    """
    conn = get_db_connection()
    try:
        cursor = conn.execute(query, params)
        result = cursor.fetchone() if fetchone else cursor.fetchall()
        conn.commit()
        return result
    finally:
        conn.close()


# ── Admin Guard Decorator ────────────────────────────────
def admin_required(f):
    """
    Ensures user is authenticated AND has admin role.
    Logs unauthorized attempts.
    """
    @wraps(f)
    def decorated(*args, **kwargs):

        # Not logged in
        if 'user_id' not in session:
            flash('Please log in first.', 'error')
            return redirect(url_for('auth.login'))

        # Not admin
        if session.get('role') != 'admin':
            log_activity(
                session.get('user_id'),
                'UNAUTHORIZED_ACCESS',
                f'Attempted admin access: {request.path}',
                'FAILURE'
            )
            abort(403)

        return f(*args, **kwargs)

    return decorated


# ════════════════════════════════════════════════════════
# ROUTE: Admin Dashboard
# ════════════════════════════════════════════════════════
@admin_bp.route('/')
@admin_required
def dashboard():
    """System overview with stats and recent logs."""

    total_users = safe_query('SELECT COUNT(*) FROM users', fetchone=True)[0]
    total_files = safe_query('SELECT COUNT(*) FROM files', fetchone=True)[0]
    total_logs  = safe_query('SELECT COUNT(*) FROM activity_logs', fetchone=True)[0]

    failed_logins = safe_query(
        "SELECT COUNT(*) FROM activity_logs WHERE action = 'FAILED_LOGIN'",
        fetchone=True
    )[0]

    unauthorized = safe_query(
        "SELECT COUNT(*) FROM activity_logs WHERE action = 'UNAUTHORIZED_ACCESS'",
        fetchone=True
    )[0]

    recent_logs = safe_query('''
        SELECT activity_logs.*, users.username
        FROM activity_logs
        LEFT JOIN users ON activity_logs.user_id = users.id
        ORDER BY activity_logs.timestamp DESC
        LIMIT 8
    ''')

    return render_template(
        'admin/dashboard.html',
        total_users=total_users,
        total_files=total_files,
        total_logs=total_logs,
        failed_logins=failed_logins,
        unauthorized=unauthorized,
        recent_logs=recent_logs
    )


# ════════════════════════════════════════════════════════
# ROUTE: User Management
# ════════════════════════════════════════════════════════
@admin_bp.route('/users')
@admin_required
def users():
    """List users with file counts."""

    all_users = safe_query('''
        SELECT users.*, COUNT(files.id) as file_count
        FROM users
        LEFT JOIN files ON users.id = files.owner_id
        GROUP BY users.id
        ORDER BY users.created_at DESC
    ''')

    return render_template('admin/users.html', users=all_users)


# ════════════════════════════════════════════════════════
# ROUTE: Toggle User Status
# ════════════════════════════════════════════════════════
@admin_bp.route('/users/<int:user_id>/toggle', methods=['POST'])
@admin_required
def toggle_user(user_id):

    if user_id == session['user_id']:
        flash('You cannot modify your own account status.', 'error')
        return redirect(url_for('admin.users'))

    user = safe_query(
        'SELECT * FROM users WHERE id = ?',
        (user_id,),
        fetchone=True
    )

    if not user:
        abort(404)

    new_status = 0 if user['is_active'] else 1

    safe_query(
        'UPDATE users SET is_active = ? WHERE id = ?',
        (new_status, user_id)
    )

    status_word = 'enabled' if new_status else 'disabled'

    log_activity(
        session['user_id'],
        'USER_TOGGLE',
        f'Admin {status_word} user: {user["username"]}'
    )

    flash(f'User "{user["username"]}" has been {status_word}.', 'success')
    return redirect(url_for('admin.users'))


# ════════════════════════════════════════════════════════
# ROUTE: Promote User
# ════════════════════════════════════════════════════════
@admin_bp.route('/users/<int:user_id>/promote', methods=['POST'])
@admin_required
def promote_user(user_id):

    user = safe_query(
        'SELECT * FROM users WHERE id = ?',
        (user_id,),
        fetchone=True
    )

    if not user:
        abort(404)

    if user['role'] == 'admin':
        flash(f'"{user["username"]}" is already an admin.', 'error')
        return redirect(url_for('admin.users'))

    safe_query(
        'UPDATE users SET role = ? WHERE id = ?',
        ('admin', user_id)
    )

    log_activity(
        session['user_id'],
        'USER_PROMOTE',
        f'Promoted to admin: {user["username"]}'
    )

    flash(f'"{user["username"]}" promoted successfully.', 'success')
    return redirect(url_for('admin.users'))


# ════════════════════════════════════════════════════════
# ROUTE: All Files
# ════════════════════════════════════════════════════════
@admin_bp.route('/files')
@admin_required
def all_files():

    files = safe_query('''
        SELECT files.*, users.username as owner_name
        FROM files
        JOIN users ON files.owner_id = users.id
        ORDER BY files.uploaded_at DESC
    ''')

    return render_template('admin/files.html', files=files)


# ════════════════════════════════════════════════════════
# ROUTE: Logs
# ════════════════════════════════════════════════════════
@admin_bp.route('/logs')
@admin_required
def logs():

    action_filter = request.args.get('action', '')

    if action_filter:
        logs = safe_query('''
            SELECT activity_logs.*, users.username
            FROM activity_logs
            LEFT JOIN users ON activity_logs.user_id = users.id
            WHERE activity_logs.action = ?
            ORDER BY activity_logs.timestamp DESC
            LIMIT 200
        ''', (action_filter,))
    else:
        logs = safe_query('''
            SELECT activity_logs.*, users.username
            FROM activity_logs
            LEFT JOIN users ON activity_logs.user_id = users.id
            ORDER BY activity_logs.timestamp DESC
            LIMIT 200
        ''')

    actions = [
        'LOGIN', 'LOGOUT', 'FAILED_LOGIN', 'REGISTER',
        'UPLOAD', 'DOWNLOAD', 'DELETE',
        'USER_TOGGLE', 'USER_PROMOTE', 'UNAUTHORIZED_ACCESS'
    ]

    return render_template(
        'admin/logs.html',
        logs=logs,
        actions=actions,
        current_filter=action_filter
    )
