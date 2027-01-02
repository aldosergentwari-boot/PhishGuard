"""Developer API credentials and privacy-minimized audit records."""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from backend.database.auth_service import auth_service


def _now():
    return datetime.now(timezone.utc).isoformat()


def initialize_developer_api():
    with auth_service.connection() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS developer_api_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            key_prefix TEXT NOT NULL,
            key_hash TEXT NOT NULL UNIQUE,
            scopes TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            last_used_at TEXT,
            revoked_at TEXT
        )""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_developer_api_keys_user ON developer_api_keys(user_id, created_at)")
        db.execute("""CREATE TABLE IF NOT EXISTS developer_api_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_id INTEGER REFERENCES developer_api_keys(id) ON DELETE SET NULL,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            event_type TEXT NOT NULL,
            status_code INTEGER NOT NULL,
            request_id TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_developer_api_events_user_time ON developer_api_events(user_id, created_at)")


def create_api_key(user_id, name, expires_in_days=90):
    if not isinstance(name, str) or not 2 <= len(name.strip()) <= 60:
        raise ValueError("Key name must contain 2 to 60 characters.")
    if expires_in_days not in (30, 90, 365):
        raise ValueError("Expiry must be 30, 90 or 365 days.")
    raw_key = "pg_live_" + secrets.token_urlsafe(32)
    prefix = raw_key[:16]
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc)
    expires = (now + timedelta(days=expires_in_days)).isoformat()
    with auth_service.connection() as db:
        active = db.execute("""SELECT COUNT(*) FROM developer_api_keys
            WHERE user_id=? AND revoked_at IS NULL AND expires_at>?""",
            (user_id, now.isoformat())).fetchone()[0]
        if active >= 10:
            raise ValueError("A maximum of 10 active API keys is allowed per account.")
        cursor = db.execute("""INSERT INTO developer_api_keys
            (user_id,name,key_prefix,key_hash,scopes,created_at,expires_at)
            VALUES (?,?,?,?,?,?,?)""",
            (user_id, name.strip(), prefix, digest, "scan:create", now.isoformat(), expires))
        key_id = cursor.lastrowid
    return {"id": key_id, "name": name.strip(), "key_prefix": prefix,
            "scopes": ["scan:create"], "created_at": now.isoformat(),
            "expires_at": expires, "api_key": raw_key}


def list_api_keys(user_id):
    with auth_service.connection() as db:
        rows = db.execute("""SELECT id,name,key_prefix,scopes,created_at,
            expires_at,last_used_at,revoked_at FROM developer_api_keys
            WHERE user_id=? ORDER BY id DESC""", (user_id,)).fetchall()
    return [dict(row, scopes=(row["scopes"] or "").split()) for row in rows]


def revoke_api_key(user_id, key_id):
    with auth_service.connection() as db:
        cursor = db.execute("""UPDATE developer_api_keys SET revoked_at=?
            WHERE id=? AND user_id=? AND revoked_at IS NULL""",
            (_now(), key_id, user_id))
        return cursor.rowcount == 1


def authenticate_api_key(raw_key):
    if not isinstance(raw_key, str) or not raw_key.startswith("pg_live_") or len(raw_key) > 160:
        return None
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    with auth_service.connection() as db:
        row = db.execute("""SELECT k.id,k.user_id,k.scopes,k.expires_at,k.revoked_at
            FROM developer_api_keys k JOIN users u ON u.id=k.user_id
            WHERE k.key_hash=? AND u.is_active=1 AND u.email_verified=1""", (digest,)).fetchone()
        if not row or row["revoked_at"]:
            return None
        try:
            expires = datetime.fromisoformat(row["expires_at"])
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            return None
        if expires <= datetime.now(timezone.utc):
            return None
        db.execute("UPDATE developer_api_keys SET last_used_at=? WHERE id=?",
                   (_now(), row["id"]))
    return {"id": row["id"], "user_id": row["user_id"],
            "scopes": (row["scopes"] or "").split()}


def record_api_event(key_id, user_id, event_type, status_code, request_id):
    with auth_service.connection() as db:
        db.execute("""INSERT INTO developer_api_events
            (key_id,user_id,event_type,status_code,request_id,created_at)
            VALUES (?,?,?,?,?,?)""",
            (key_id, user_id, event_type, int(status_code), request_id, _now()))


def get_api_usage(user_id, limit=50):
    with auth_service.connection() as db:
        rows = db.execute("""SELECT event_type,status_code,COUNT(*) AS total
            FROM developer_api_events WHERE user_id=?
            AND created_at >= ? GROUP BY event_type,status_code
            ORDER BY event_type,status_code""",
            (user_id, (datetime.now(timezone.utc) - timedelta(days=30)).isoformat())).fetchall()
        events = db.execute("""SELECT event_type,status_code,request_id,created_at
            FROM developer_api_events WHERE user_id=?
            ORDER BY id DESC LIMIT ?""", (user_id, limit)).fetchall()
    return {"window_days": 30, "totals": [dict(row) for row in rows],
            "recent_events": [dict(row) for row in events]}
