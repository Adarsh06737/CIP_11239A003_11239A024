import os
import uuid
import io
from flask import (Blueprint, render_template, request,
                   redirect, url_for, session, flash,
                   send_file, abort)
from werkzeug.utils import secure_filename
from functools import wraps
from models import get_db_connection
from encryption import encrypt_file, decrypt_file, hash_file
from auth import log_activity

files_bp = Blueprint('files', __name__)

ALLOWED_EXTENSIONS = {
    'txt', 'pdf', 'png', 'jpg', 'jpeg',
    'docx', 'xlsx', 'csv', 'zip'
}

MAX_FILE_SIZE = 16 * 1024 * 1024  # 16MB


# ── Helpers ─────────────────────────────────────────────
def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in.', 'error')
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated


def get_upload_path(filename):
    return os.path.join(os.getcwd(), 'uploads', filename)


# ════════════════════════════════════════════════════════
# ROUTE: Upload
# ════════════════════════════════════════════════════════
@files_bp.route('/upload', methods=['GET', 'POST'])
@login_required
def upload():

    if request.method == 'POST':

        file = request.files.get('file')

        if not file or file.filename == '':
            flash('No file selected.', 'error')
            return redirect(request.url)

        original_name = secure_filename(file.filename)

        # Validate extension
        if not allowed_file(original_name):
            log_activity(session['user_id'], 'UPLOAD',
                         f'Blocked type: {original_name}', 'FAILURE')
            flash('File type not allowed.', 'error')
            return redirect(request.url)

        # Read file safely
        file_bytes = file.read()

        # Validate size
        if len(file_bytes) > MAX_FILE_SIZE:
            flash('File exceeds 16MB limit.', 'error')
            return redirect(request.url)

        try:
            file_hash = hash_file(file_bytes)
            encrypted_bytes = encrypt_file(file_bytes)
        except Exception as e:
            flash('Encryption failed.', 'error')
            return redirect(request.url)

        stored_name = f"{uuid.uuid4().hex}.enc"
        save_path = get_upload_path(stored_name)

        try:
            with open(save_path, 'wb') as f:
                f.write(encrypted_bytes)
        except Exception:
            flash('Failed to store file.', 'error')
            return redirect(request.url)

        # Save metadata
        conn = get_db_connection()
        try:
            conn.execute('''
                INSERT INTO files (original_name, stored_name, file_hash, owner_id)
                VALUES (?, ?, ?, ?)
            ''', (original_name, stored_name, file_hash, session['user_id']))
            conn.commit()
        finally:
            conn.close()

        log_activity(session['user_id'], 'UPLOAD',
                     f'Uploaded: {original_name}')

        flash(f'"{original_name}" uploaded successfully!', 'success')
        return redirect(url_for('files.my_files'))

    return render_template('upload.html')


# ════════════════════════════════════════════════════════
# ROUTE: View Files
# ════════════════════════════════════════════════════════
@files_bp.route('/files')
@login_required
def my_files():

    conn = get_db_connection()

    try:
        if session.get('role') == 'admin':
            files = conn.execute('''
                SELECT files.*, users.username as owner_name
                FROM files
                JOIN users ON files.owner_id = users.id
                ORDER BY files.uploaded_at DESC
            ''').fetchall()
        else:
            files = conn.execute('''
                SELECT files.*, users.username as owner_name
                FROM files
                JOIN users ON files.owner_id = users.id
                WHERE files.owner_id = ?
                ORDER BY files.uploaded_at DESC
            ''', (session['user_id'],)).fetchall()
    finally:
        conn.close()

    return render_template('files.html', files=files)


# ════════════════════════════════════════════════════════
# ROUTE: Download
# ════════════════════════════════════════════════════════

@files_bp.route('/download/<int:file_id>')
@login_required
def download(file_id):

    conn = get_db_connection()
    file_record = conn.execute(
        'SELECT * FROM files WHERE id = ?', (file_id,)
    ).fetchone()
    conn.close()

    if not file_record:
        abort(404)

    # Access control
    if (file_record['owner_id'] != session['user_id'] and
            session.get('role') != 'admin'):

        log_activity(session['user_id'], 'DOWNLOAD',
                     f'Unauthorized decrypt attempt file_id={file_id}', 'FAILURE')
        abort(403)

    file_path = os.path.join('uploads', file_record['stored_name'])

    if not os.path.exists(file_path):
        flash('File not found.', 'error')
        return redirect(url_for('files.my_files'))

    try:
        # Read encrypted file
        with open(file_path, 'rb') as f:
            encrypted_bytes = f.read()

        # 🔐 Decrypt here
        decrypted_bytes = decrypt_file(encrypted_bytes)

    except ValueError:
        log_activity(session['user_id'], 'DOWNLOAD',
                     f'Tampered file detected id={file_id}', 'FAILURE')
        flash('⚠️ File integrity compromised!', 'error')
        return redirect(url_for('files.my_files'))

    except Exception:
        log_activity(session['user_id'], 'DOWNLOAD',
                     f'Decryption failed id={file_id}', 'FAILURE')
        flash('Decryption failed.', 'error')
        return redirect(url_for('files.my_files'))

    # Integrity check
    if hash_file(decrypted_bytes) != file_record['file_hash']:
        log_activity(session['user_id'], 'DOWNLOAD',
                     f'Hash mismatch id={file_id}', 'FAILURE')
        flash('⚠️ Integrity verification failed!', 'error')
        return redirect(url_for('files.my_files'))

    log_activity(session['user_id'], 'DOWNLOAD',
                 f'Decrypted & downloaded: {file_record["original_name"]}')

    # Return decrypted file
    return send_file(
        io.BytesIO(decrypted_bytes),
        download_name=file_record['original_name'],
        as_attachment=True
    )

# ════════════════════════════════════════════════════════
# ROUTE: Delete
# ════════════════════════════════════════════════════════
@files_bp.route('/delete/<int:file_id>', methods=['POST'])
@login_required
def delete(file_id):

    conn = get_db_connection()
    file_record = conn.execute(
        'SELECT * FROM files WHERE id = ?', (file_id,)
    ).fetchone()

    if not file_record:
        conn.close()
        abort(404)

    if (file_record['owner_id'] != session['user_id'] and
            session.get('role') != 'admin'):
        conn.close()
        abort(403)

    file_path = get_upload_path(file_record['stored_name'])

    try:
        if os.path.exists(file_path):
            os.remove(file_path)
    except Exception:
        flash('Error deleting file from storage.', 'error')

    conn.execute('DELETE FROM files WHERE id = ?', (file_id,))
    conn.commit()
    conn.close()

    log_activity(session['user_id'], 'DELETE',
                 f'Deleted: {file_record["original_name"]}')

    flash(f'"{file_record["original_name"]}" deleted.', 'success')
    return redirect(url_for('files.my_files'))

# ════════════════════════════════════════════════════════
# ROUTE: Decryption
# ════════════════════════════════════════════════════════


@files_bp.route('/decrypt', methods=['GET', 'POST'])
@login_required
def decrypt_upload():

    if request.method == 'POST':

        file = request.files.get('file')

        if not file or file.filename == '':
            flash('No file selected.', 'error')
            return redirect(request.url)

        filename = secure_filename(file.filename)

        # Only allow .enc files
        if not filename.endswith('.enc'):
            flash('Only encrypted (.enc) files allowed.', 'error')
            return redirect(request.url)

        try:
            encrypted_bytes = file.read()

            # 🔐 Decrypt
            decrypted_bytes = decrypt_file(encrypted_bytes)

        except ValueError:
            flash('⚠️ File integrity failed! Possible tampering.', 'error')
            return redirect(request.url)

        except Exception:
            flash('Decryption failed.', 'error')
            return redirect(request.url)

        log_activity(session['user_id'], 'DECRYPT',
                     f'Manual decrypt: {filename}')

        # Return decrypted file
        return send_file(
            io.BytesIO(decrypted_bytes),
            download_name=filename.replace('.enc', '_decrypted'),
            as_attachment=True
        )

    return render_template('decrypt.html')