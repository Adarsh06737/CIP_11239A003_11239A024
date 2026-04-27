# models.py
# -------------------------------------------------------
# Database Layer (SQLite)
# Improved with constraints, indexes, and safety
# -------------------------------------------------------

import sqlite3

DATABASE = 'database.db'


# ── DB Connection Helper ────────────────────────────────
def get_db_connection():
    """
    Returns SQLite connection with:
    - Row access by column name
    - Foreign key enforcement enabled
    """
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row

    # Enable foreign key constraints
    conn.execute('PRAGMA foreign_keys = ON')

    return conn


# ── Initialize Database ─────────────────────────────────
def init_db():
    """
    Creates all tables and indexes.
    Safe to run multiple times.
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    try:
        # ── USERS TABLE ────────────────────────────────
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT    NOT NULL UNIQUE,
                email       TEXT    NOT NULL UNIQUE,
                password    TEXT    NOT NULL,
                role        TEXT    NOT NULL DEFAULT 'user',
                is_active   INTEGER NOT NULL DEFAULT 1,
                created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # ── FILES TABLE ────────────────────────────────
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS files (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                original_name TEXT    NOT NULL,
                stored_name   TEXT    NOT NULL UNIQUE,
                file_hash     TEXT    NOT NULL,
                owner_id      INTEGER NOT NULL,
                uploaded_at   DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (owner_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE
            )
        ''')

        # ── ACTIVITY LOGS TABLE ────────────────────────
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS activity_logs (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id    INTEGER,
                action     TEXT    NOT NULL,
                detail     TEXT,
                ip_address TEXT,
                status     TEXT    NOT NULL DEFAULT 'SUCCESS',
                timestamp  DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE SET NULL
            )
        ''')

        # ── INDEXES (Performance Boost) ────────────────
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_files_owner ON files(owner_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_user ON activity_logs(user_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_action ON activity_logs(action)')

        conn.commit()
        print("[✓] Database initialized successfully.")

    except Exception as e:
        print(f"[✗] Database initialization failed: {e}")

    finally:
        conn.close()


# ── Auto Initialize on Import ───────────────────────────
init_db()