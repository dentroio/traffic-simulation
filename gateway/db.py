import sqlite3
import json
import uuid
from datetime import datetime
from pathlib import Path
from werkzeug.security import generate_password_hash, check_password_hash

DB_PATH = Path('/home/steve/mab-registration/mab_registration.db')

def get_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    
    c.execute('''
    CREATE TABLE IF NOT EXISTS operators (
        operator_id TEXT PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        email TEXT,
        full_name TEXT,
        password_hash TEXT,
        role TEXT DEFAULT 'user',
        auth_method TEXT DEFAULT 'password',
        allow_password_fallback BOOLEAN DEFAULT FALSE,
        source TEXT DEFAULT 'local',
        is_active BOOLEAN DEFAULT TRUE,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_login TIMESTAMP
    )
    ''')
    
    c.execute('''
    CREATE TABLE IF NOT EXISTS authenticators (
        provider TEXT PRIMARY KEY,
        settings TEXT
    )
    ''')
    
    conn.commit()
    
    # Seed default admin if no operators exist
    count = c.execute("SELECT COUNT(*) as count FROM operators").fetchone()['count']
    if count == 0:
        op_id = str(uuid.uuid4())
        pw_hash = generate_password_hash('admin123')
        c.execute('''
        INSERT INTO operators (operator_id, username, full_name, password_hash, role, auth_method, source, is_active)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (op_id, 'admin', 'Local Administrator', pw_hash, 'admin', 'password', 'local', True))
        conn.commit()
        print("Default local admin account created (admin / admin123)")

    conn.close()

def get_duo_sso_config():
    conn = get_db()
    row = conn.execute("SELECT settings FROM authenticators WHERE provider = 'duo_sso'").fetchone()
    conn.close()
    if row and row['settings']:
        return json.loads(row['settings'])
    return {
        'enabled': False,
        'client_id': '',
        'client_secret': '',
        'issuer': '',
        'redirect_uri': ''
    }

def save_duo_sso_config(config):
    conn = get_db()
    conn.execute(
        "INSERT INTO authenticators (provider, settings) VALUES ('duo_sso', ?) ON CONFLICT(provider) DO UPDATE SET settings=excluded.settings",
        (json.dumps(config),)
    )
    conn.commit()
    conn.close()

def get_duo_mfa_config():
    conn = get_db()
    row = conn.execute("SELECT settings FROM authenticators WHERE provider = 'duo_mfa'").fetchone()
    conn.close()
    if row and row['settings']:
        return json.loads(row['settings'])
    return {
        'enabled': False,
        'client_id': '',
        'client_secret': '',
        'api_hostname': '',
        'redirect_uri': ''
    }

def save_duo_mfa_config(config):
    conn = get_db()
    conn.execute(
        "INSERT INTO authenticators (provider, settings) VALUES ('duo_mfa', ?) ON CONFLICT(provider) DO UPDATE SET settings=excluded.settings",
        (json.dumps(config),)
    )
    conn.commit()
    conn.close()

def get_all_operators():
    conn = get_db()
    rows = conn.execute("SELECT * FROM operators ORDER BY username").fetchall()
    conn.close()
    return [dict(row) for row in rows]

def get_operator(username):
    conn = get_db()
    row = conn.execute("SELECT * FROM operators WHERE username = ?", (username,)).fetchone()
    conn.close()
    if row:
        return dict(row)
    return None

def get_operator_by_id(operator_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM operators WHERE operator_id = ?", (operator_id,)).fetchone()
    conn.close()
    if row:
        return dict(row)
    return None

def create_operator(username, password, email=None, full_name=None, role='user', auth_method='password', allow_password_fallback=False, source='local'):
    conn = get_db()
    op_id = str(uuid.uuid4())
    pw_hash = generate_password_hash(password) if password else None
    
    try:
        conn.execute('''
        INSERT INTO operators (operator_id, username, email, full_name, password_hash, role, auth_method, allow_password_fallback, source)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (op_id, username, email, full_name, pw_hash, role, auth_method, allow_password_fallback, source))
        conn.commit()
        return True, op_id
    except sqlite3.IntegrityError:
        return False, "Username already exists"
    finally:
        conn.close()

def update_operator(operator_id, data):
    conn = get_db()
    fields = []
    values = []
    for k, v in data.items():
        if k == 'password':
            fields.append("password_hash = ?")
            values.append(generate_password_hash(v) if v else None)
        else:
            fields.append(f"{k} = ?")
            values.append(v)
    
    if not fields:
        return True
    
    values.append(operator_id)
    try:
        conn.execute(f"UPDATE operators SET {', '.join(fields)} WHERE operator_id = ?", values)
        conn.commit()
        return True
    except Exception as e:
        print(f"Error updating operator: {e}")
        return False
    finally:
        conn.close()

def delete_operator(operator_id):
    conn = get_db()
    try:
        conn.execute("DELETE FROM operators WHERE operator_id = ?", (operator_id,))
        conn.commit()
        return True
    except Exception as e:
        print(f"Error deleting operator: {e}")
        return False
    finally:
        conn.close()

def update_last_login(username):
    conn = get_db()
    conn.execute("UPDATE operators SET last_login = CURRENT_TIMESTAMP WHERE username = ?", (username,))
    conn.commit()
    conn.close()

def authenticate_operator(username, password):
    op = get_operator(username)
    if not op or not op['is_active']:
        return False, None
    
    if op['source'] == 'local' and op['password_hash']:
        if check_password_hash(op['password_hash'], password):
            update_last_login(username)
            return True, op
    return False, op

def check_operator_admin(username):
    op = get_operator(username)
    if op and op['is_active'] and op['role'] == 'admin':
        return True
    return False

# Initialize the db on import
try:
    init_db()
except Exception as e:
    print(f"Failed to initialize DB: {e}")
