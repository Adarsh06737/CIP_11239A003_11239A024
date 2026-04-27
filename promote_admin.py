# promote_admin.py
# -------------------------------------------------------
# Utility Script: Promote a user to admin role
# Improved with validation, confirmation, and CLI support
# -------------------------------------------------------

import sys
from models import get_db_connection


def promote_to_admin(username):
    """
    Promotes a user to admin role.
    """
    if not username or len(username) < 3:
        print("[✗] Invalid username.")
        return

    conn = get_db_connection()

    try:
        user = conn.execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()

        if not user:
            print(f"[✗] User '{username}' not found.")
            return

        if user['role'] == 'admin':
            print(f"[!] '{username}' is already an admin.")
            return

        # Confirmation prompt
        confirm = input(f"Promote '{username}' to admin? (y/N): ").strip().lower()
        if confirm != 'y':
            print("[!] Operation cancelled.")
            return

        conn.execute(
            'UPDATE users SET role = ? WHERE username = ?',
            ('admin', username)
        )
        conn.commit()

        print(f"[✓] '{username}' has been promoted to admin.")

    except Exception as e:
        print(f"[✗] Error: {e}")

    finally:
        conn.close()


# ── Entry Point ─────────────────────────────────────────
if __name__ == '__main__':

    # Allow CLI usage:
    # python promote_admin.py username
    if len(sys.argv) > 1:
        username = sys.argv[1]
    else:
        username = input("Enter username to promote: ").strip()

    promote_to_admin(username)