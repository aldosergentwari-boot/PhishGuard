"""Extended owner-management APIs for PhishGuard.

All mutations require an authenticated owner session and the session CSRF token.
"""
import calendar
import json
import secrets
import os
import re
from datetime import datetime, timedelta, timezone

from flask import Blueprint, jsonify, request, session

from backend.database.auth_service import auth_service
from backend.routes.admin import _authorized_admin

admin_management_bp = Blueprint("admin_management", __name__)


def _ensure_tables(db):
    db.execute("""CREATE TABLE IF NOT EXISTS admin_audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        actor_user_id INTEGER NOT NULL,
        action TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT,
        details TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit_log(created_at DESC)")
    db.execute("""CREATE TABLE IF NOT EXISTS user_notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        message TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT 'account',
        read_at TEXT,
        created_at TEXT NOT NULL
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS idx_user_notifications_user ON user_notifications(user_id, created_at DESC)")
    notification_columns = {row["name"] for row in db.execute("PRAGMA table_info(user_notifications)").fetchall()}
    if "action_url" not in notification_columns:
        db.execute("ALTER TABLE user_notifications ADD COLUMN action_url TEXT NOT NULL DEFAULT ''")
    db.execute("""CREATE TABLE IF NOT EXISTS admin_inbox_notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
        event_type TEXT NOT NULL,
        title TEXT NOT NULL,
        message TEXT NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        read_at TEXT,
        created_at TEXT NOT NULL
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS idx_admin_inbox_created ON admin_inbox_notifications(created_at DESC)")


def _guard(mutate=False):
    if not _authorized_admin():
        return jsonify({"success": False, "error": "Owner authorization required."}), 401
    if mutate:
        expected = session.get("csrf_token", "")
        supplied = request.headers.get("X-CSRF-Token", "")
        if not expected or not supplied or not secrets.compare_digest(expected, supplied):
            return jsonify({"success": False, "error": "Security token missing or invalid."}), 403
    return None


def _audit(db, action, target_type, target_id="", details=""):
    db.execute(
        """INSERT INTO admin_audit_log(actor_user_id,action,target_type,target_id,details,created_at)
           VALUES (?,?,?,?,?,?)""",
        (session["phishguard_admin_user_id"], action, target_type, str(target_id), details[:500],
         datetime.now(timezone.utc).isoformat()),
    )


def _owner_email():
    return os.getenv("PHISHGUARD_OWNER_EMAIL", "").strip().lower()


def _json():
    value = request.get_json(silent=True)
    return value if isinstance(value, dict) else {}


def _page():
    try:
        limit = min(max(int(request.args.get("limit", 25)), 1), 100)
        offset = max(int(request.args.get("offset", 0)), 0)
    except (TypeError, ValueError):
        return None, None
    return limit, offset



@admin_management_bp.get("/api/admin/management/financial-summary")
def management_financial_summary():
    """Expose currency-separated ledger totals and recent entries to the owner."""
    denied = _guard()
    if denied:
        return denied
    limit, offset = _page()
    if limit is None:
        return jsonify({"success": False, "error": "Invalid pagination."}), 400

    from backend.services.financial_ledger import get_financial_summary

    with auth_service.connection() as db:
        rows = db.execute(
            """SELECT id,tx_ref,provider,provider_transaction_id,entry_type,
                      direction,amount_minor,currency,created_at,notes
               FROM financial_ledger_entries
               ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?""",
            (limit, offset),
        ).fetchall()
        total = db.execute(
            "SELECT COUNT(*) FROM financial_ledger_entries"
        ).fetchone()[0]

    return jsonify({
        "success": True,
        "summary": get_financial_summary(),
        "entries": [dict(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }), 200


@admin_management_bp.post("/api/admin/management/financial-reconcile")
def management_financial_reconcile():
    """Backfill successful verified payments into the ledger (owner + CSRF only)."""
    denied = _guard(True)
    if denied:
        return denied
    data = _json()
    limit = data.get("limit", 500)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 5000:
        return jsonify({"success": False, "error": "Limit must be a whole number from 1 to 5000."}), 400
    from backend.services.financial_ledger import reconcile_successful_payments
    result = reconcile_successful_payments(limit=limit)
    return jsonify({"success": True, **result}), 200

@admin_management_bp.get("/api/admin/management/users")
def management_users():
    denied = _guard()
    if denied: return denied
    limit, offset = _page()
    if limit is None:
        return jsonify({"success": False, "error": "Invalid pagination."}), 400
    search = request.args.get("q", "").strip()[:254]
    status = request.args.get("status", "").lower()
    plan = request.args.get("plan", "").lower()
    if status not in ("", "active", "suspended", "verified", "unverified"):
        return jsonify({"success": False, "error": "Invalid account filter."}), 400
    if plan not in ("", "guest", "free", "pro", "business"):
        return jsonify({"success": False, "error": "Invalid plan filter."}), 400
    # The authenticated owner account is not a customer record and must not
    # appear in customer-management listings or pagination totals.
    clauses, args = ["u.id <> ?"], [session.get("phishguard_admin_user_id")]
    if search:
        clauses.append("u.email LIKE ?")
        args.append(f"%{search}%")
    if status == "active": clauses.append("u.is_active=1")
    if status == "suspended": clauses.append("u.is_active=0")
    if status == "verified": clauses.append("u.email_verified=1")
    if status == "unverified": clauses.append("u.email_verified=0")
    if plan:
        clauses.append("COALESCE(s.plan_id,'free')=?")
        args.append(plan)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with auth_service.connection() as db:
        _ensure_tables(db)
        rows = db.execute(
            f"""SELECT u.id,u.email,u.created_at,u.is_active,u.email_verified,
                       COALESCE(s.plan_id,'free') AS plan_id,s.status AS subscription_status,
                       s.current_period_end
                FROM users u LEFT JOIN subscriptions s ON s.id=(
                    SELECT MAX(s2.id) FROM subscriptions s2 WHERE s2.user_id=u.id
                ){where} ORDER BY u.created_at DESC LIMIT ? OFFSET ?""",
            (*args, limit, offset),
        ).fetchall()
        total = db.execute(f"SELECT COUNT(*) FROM users u LEFT JOIN subscriptions s ON s.id=(SELECT MAX(s2.id) FROM subscriptions s2 WHERE s2.user_id=u.id){where}", args).fetchone()[0]
    from backend.services.plan_service import get_account_plan, get_usage
    users = []
    for row in rows:
        item = dict(row)
        item["is_owner"] = (
            item["email"].strip().lower() == _owner_email()
            or item["id"] == session.get("phishguard_admin_user_id")
        )
        plan_id = get_account_plan(item["id"])["plan_id"]
        item["scan_usage"] = get_usage(f"account:{item['id']}", plan_id)
        users.append(item)
    return jsonify({"success": True, "users": users, "total": total, "limit": limit, "offset": offset})


@admin_management_bp.get("/api/admin/management/users/<int:user_id>/scans")
def management_user_scans(user_id):
    """Return a user's scan history to the authenticated owner, including the owner account."""
    denied = _guard()
    if denied:
        return denied
    try:
        limit = min(max(int(request.args.get("limit", 50)), 1), 100)
        offset = max(int(request.args.get("offset", 0)), 0)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid pagination."}), 400

    with auth_service.connection() as db:
        user = db.execute("SELECT id,email FROM users WHERE id=?", (user_id,)).fetchone()
        if not user:
            return jsonify({"success": False, "error": "User not found."}), 404

    from backend.database.history_service import get_history_service
    history = get_history_service().get_history(
        owner_id=f"account:{user_id}", limit=limit, offset=offset
    )
    return jsonify({
        "success": True,
        "user": {"id": user["id"], "email": user["email"],
                 "is_owner": user["email"].strip().lower() == _owner_email()
                 or user["id"] == session.get("phishguard_admin_user_id")},
        "scans": history["scans"],
        "total": history["total"],
        "limit": limit,
        "offset": offset,
        "summary": history["summary"],
    }), 200


@admin_management_bp.post("/api/admin/management/users/<int:user_id>/scan-limit")
def set_user_scan_limit(user_id):
    denied = _guard(True)
    if denied: return denied
    data = _json()
    monthly_limit = data.get("monthly_limit")
    reason = data.get("reason", "")
    if monthly_limit is not None and (
        isinstance(monthly_limit, bool) or not isinstance(monthly_limit, int)
        or monthly_limit < 0 or monthly_limit > 100000
    ):
        return jsonify({"success": False, "error": "Monthly scan limit must be a whole number from 0 to 100000, or null to restore the plan default."}), 400
    if not isinstance(reason, str) or len(reason.strip()) < 3 or len(reason) > 200:
        return jsonify({"success": False, "error": "Provide a reason between 3 and 200 characters."}), 400

    now = datetime.now(timezone.utc).isoformat()
    with auth_service.connection() as db:
        _ensure_tables(db)
        user = db.execute("SELECT id,email FROM users WHERE id=?", (user_id,)).fetchone()
        if not user:
            return jsonify({"success": False, "error": "User not found."}), 404
        if (
            user_id == session.get("phishguard_admin_user_id")
            or user["email"].strip().lower() == _owner_email()
        ):
            return jsonify({"success": False, "error": "The owner account is not a customer account."}), 400
        if monthly_limit is None:
            db.execute("DELETE FROM admin_scan_limit_overrides WHERE user_id=?", (user_id,))
            details = "Restored plan default: " + reason.strip()
            action = "user.scan_limit_reset"
            message = "Your monthly URL scan allowance has been restored to the standard limit for your current plan."
        else:
            db.execute(
                """INSERT INTO admin_scan_limit_overrides(user_id,monthly_limit,reason,updated_by,updated_at)
                   VALUES (?,?,?,?,?)
                   ON CONFLICT(user_id) DO UPDATE SET monthly_limit=excluded.monthly_limit,
                       reason=excluded.reason,updated_by=excluded.updated_by,updated_at=excluded.updated_at""",
                (user_id, monthly_limit, reason.strip(), session["phishguard_admin_user_id"], now),
            )
            details = f"Monthly scan limit set to {monthly_limit}: {reason.strip()}"
            action = "user.scan_limit_updated"
            message = f"Your monthly URL scan allowance has been set to {monthly_limit:,} scans. Existing bonus scans, if any, are added separately."

        _audit(db, action, "user", user_id, details)
        db.execute(
            "INSERT INTO user_notifications(user_id,title,message,category,created_at) VALUES (?,?,?,?,?)",
            (user_id, "Monthly scan allowance updated", message, "account", now),
        )

    from backend.services.plan_service import get_account_plan, get_usage
    plan_id = get_account_plan(user_id)["plan_id"]
    usage = get_usage(f"account:{user_id}", plan_id)
    return jsonify({"success": True, "user_id": user_id, "monthly_limit": monthly_limit, "usage": usage})


@admin_management_bp.post("/api/admin/management/users/<int:user_id>/status")
def set_user_status(user_id):
    denied = _guard(True)
    if denied: return denied
    data = _json()
    active = data.get("active")
    reason = data.get("reason", "")
    if not isinstance(active, bool) or not isinstance(reason, str) or len(reason.strip()) < 3 or len(reason) > 200:
        return jsonify({"success": False, "error": "Provide active=true/false and a reason (3–200 characters)."}), 400
    if user_id == session.get("phishguard_admin_user_id") and not active:
        return jsonify({"success": False, "error": "The owner cannot suspend their own account."}), 400
    now = datetime.now(timezone.utc).isoformat()
    with auth_service.connection() as db:
        _ensure_tables(db)
        user = db.execute("SELECT id,email,is_active FROM users WHERE id=?", (user_id,)).fetchone()
        if not user: return jsonify({"success": False, "error": "User not found."}), 404
        db.execute("UPDATE users SET is_active=?,session_version=session_version+1 WHERE id=?", (int(active), user_id))
        _audit(db, "user.activated" if active else "user.suspended", "user", user_id, reason.strip())
        db.execute(
            "INSERT INTO user_notifications(user_id,title,message,category,created_at) VALUES (?,?,?,?,?)",
            (user_id, "Account status updated",
             "Your account has been reactivated." if active else "Your account has been suspended. Contact support if you believe this is an error.",
             "account", now),
        )
    return jsonify({"success": True, "user_id": user_id, "is_active": active})


@admin_management_bp.post("/api/admin/management/users/<int:user_id>/plan")
def set_user_plan(user_id):
    denied = _guard(True)
    if denied: return denied
    data = _json()
    plan = data.get("plan_id")
    reason = data.get("reason", "")
    payment_confirmed = data.get("payment_confirmed")
    payment_reference = data.get("payment_reference", "")
    if plan not in ("free", "pro", "business") or not isinstance(reason, str) or len(reason.strip()) < 3 or len(reason) > 200:
        return jsonify({"success": False, "error": "Choose Free, Pro, or Business and provide a reason."}), 400
    if plan in ("pro", "business") and (
        payment_confirmed is not True or not isinstance(payment_reference, str)
        or len(payment_reference.strip()) < 3 or len(payment_reference) > 120
    ):
        return jsonify({"success": False, "error": "Paid plans can only be activated after you confirm the money arrived and provide its transaction reference."}), 400
    now = datetime.now(timezone.utc)
    months = {"free": 0, "pro": 1, "business": 7}[plan]
    end = None
    if months:
        index = now.month - 1 + months
        year, month = now.year + index // 12, index % 12 + 1
        day = min(now.day, calendar.monthrange(year, month)[1])
        end = now.replace(year=year, month=month, day=day).isoformat()
    stamp = now.isoformat()
    with auth_service.connection() as db:
        _ensure_tables(db)
        user = db.execute("SELECT id,email FROM users WHERE id=? AND is_active=1", (user_id,)).fetchone()
        if not user: return jsonify({"success": False, "error": "Active user not found."}), 404
        if user["email"].strip().lower() == _owner_email():
            return jsonify({"success": False, "error": "Owner account is not a customer account."}), 400
        # A manual plan override replaces the previous active plan; it must not
        # leave multiple active subscriptions for the same customer.
        db.execute(
            "UPDATE subscriptions SET status='cancelled',updated_at=? WHERE user_id=? AND status='active'",
            (stamp, user_id),
        )
        db.execute(
            """INSERT INTO subscriptions(user_id,plan_id,status,billing_interval_months,started_at,
               current_period_end,provider,provider_subscription_id,created_at,updated_at)
               VALUES (?,?, 'active', ?,?,?, 'admin', ?,?,?)""",
            (user_id, plan, months, stamp, end, f"admin-{secrets.token_hex(16)}", stamp, stamp),
        )
        _audit(db, "subscription.plan_changed", "user", user_id, f"{plan}: {reason.strip()}" + (f"; payment ref: {payment_reference.strip()}" if plan in ("pro", "business") else ""))
        db.execute(
            "INSERT INTO user_notifications(user_id,title,message,category,created_at) VALUES (?,?,?,?,?)",
            (user_id, "Your PhishGuard plan changed", f"Your account plan is now {plan.title()}.", "subscription", stamp),
        )
    return jsonify({"success": True, "user_id": user_id, "plan_id": plan, "current_period_end": end})


@admin_management_bp.get("/api/admin/management/payments")
def management_payments():
    denied = _guard()
    if denied: return denied
    limit, offset = _page()
    if limit is None: return jsonify({"success": False, "error": "Invalid pagination."}), 400
    status = request.args.get("status", "").lower()
    q = request.args.get("q", "").strip()[:254]
    if status and status not in ("pending", "successful", "failed", "cancelled"):
        return jsonify({"success": False, "error": "Invalid payment status."}), 400
    clauses, args = ["LOWER(u.email) <> ?"], [_owner_email()]
    if status: clauses.append("p.status=?"); args.append(status)
    if q: clauses.append("u.email LIKE ?"); args.append(f"%{q}%")
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with auth_service.connection() as db:
        rows = db.execute(
            f"""SELECT p.id,p.user_id,u.email,p.plan_id,p.amount,p.currency,p.payment_method,
                       p.status,p.provider,p.tx_ref,p.provider_transaction_id,p.created_at,p.updated_at
                FROM payment_transactions p JOIN users u ON u.id=p.user_id{where}
                ORDER BY p.created_at DESC LIMIT ? OFFSET ?""", (*args,limit,offset)
        ).fetchall()
        total = db.execute(
            f"SELECT COUNT(*) FROM payment_transactions p JOIN users u ON u.id=p.user_id{where}", args
        ).fetchone()[0]
    return jsonify({"success": True, "payments": [dict(r) for r in rows], "total": total, "limit": limit, "offset": offset})


@admin_management_bp.get("/api/admin/management/payments/<int:payment_id>")
def payment_detail(payment_id):
    denied = _guard()
    if denied: return denied
    with auth_service.connection() as db:
        row = db.execute(
            """SELECT p.*,u.email FROM payment_transactions p JOIN users u ON u.id=p.user_id
               WHERE p.id=? AND LOWER(u.email)<>?""",
            (payment_id, _owner_email()),
        ).fetchone()
    if not row: return jsonify({"success": False, "error": "Payment not found."}), 404
    return jsonify({"success": True, "payment": dict(row)})


@admin_management_bp.get("/api/admin/management/analytics")
def management_analytics():
    denied = _guard()
    if denied: return denied
    now = datetime.now(timezone.utc)
    month_start = now.replace(day=1,hour=0,minute=0,second=0,microsecond=0).isoformat()
    # Initialize the history schema before opening the analytics read transaction.
    from backend.database.history_service import get_history_service
    get_history_service()
    with auth_service.connection() as db:
        owner = _owner_email()
        users = db.execute("SELECT COUNT(*) FROM users WHERE LOWER(email)<>?", (owner,)).fetchone()[0]
        active = db.execute("SELECT COUNT(*) FROM users WHERE is_active=1 AND LOWER(email)<>?", (owner,)).fetchone()[0]
        paid = db.execute("""SELECT COUNT(*) FROM subscriptions s JOIN users u ON u.id=s.user_id
            WHERE LOWER(u.email)<>? AND s.status='active' AND s.plan_id IN ('pro','business')
            AND (s.current_period_end IS NULL OR s.current_period_end>?)
            AND s.id=(SELECT MAX(s2.id) FROM subscriptions s2 WHERE s2.user_id=s.user_id)""",
            (owner, now.isoformat())).fetchone()[0]
        revenue = db.execute("""SELECT COALESCE(SUM(p.amount),0) FROM payment_transactions p JOIN users u ON u.id=p.user_id
            WHERE LOWER(u.email)<>? AND p.status='successful'""", (owner,)).fetchone()[0]
        monthly = db.execute("""SELECT COALESCE(SUM(p.amount),0) FROM payment_transactions p JOIN users u ON u.id=p.user_id
            WHERE LOWER(u.email)<>? AND p.status='successful' AND p.created_at>=?""", (owner, month_start)).fetchone()[0]
        # Scan usage is an operational metric; scan_usage stores an identity key, not users.user_id.
        scans = db.execute("SELECT COUNT(*) FROM scan_usage WHERE scanned_at>=?", (month_start,)).fetchone()[0]
        payment_counts = db.execute("""SELECT p.status,COUNT(*) AS n FROM payment_transactions p JOIN users u ON u.id=p.user_id
            WHERE LOWER(u.email)<>? GROUP BY p.status""", (owner,)).fetchall()
        # Threat analysis must use retained scan verdicts, not scan_usage:
        # scan_usage is a quota ledger and counts every scan without its verdict.
        from backend.database.connection import using_postgres
        history_table = (
            db.execute("SELECT to_regclass('scan_history') AS table_name").fetchone()["table_name"]
            if using_postgres()
            else db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='scan_history'"
            ).fetchone()
        )
        scan_rows = db.execute(
            """SELECT substr(scanned_at, 1, 10) AS scan_day,
                      SUM(CASE WHEN UPPER(prediction)='PHISHING' THEN 1 ELSE 0 END) AS phishing,
                      SUM(CASE WHEN UPPER(prediction)='SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious,
                      SUM(CASE WHEN UPPER(prediction)='LEGITIMATE' THEN 1 ELSE 0 END) AS legitimate
               FROM scan_history
               WHERE scanned_at >= ?
               GROUP BY substr(scanned_at, 1, 10) ORDER BY scan_day""",
            ((now - timedelta(days=6)).replace(hour=0, minute=0, second=0, microsecond=0).isoformat(),),
        ).fetchall() if history_table else []
    scan_counts = {
        str(row["scan_day"]): {
            "phishing": int(row["phishing"] or 0),
            "suspicious": int(row["suspicious"] or 0),
            "legitimate": int(row["legitimate"] or 0),
        }
        for row in scan_rows
    }
    # Use the combined monthly plan allowance as the chart scale, rather than
    # normalizing to the busiest day (which made one scan fill the entire chart).
    with auth_service.connection() as db:
        capacity_row = db.execute(
            """SELECT COALESCE(SUM(
                   COALESCE(o.monthly_limit,
                       CASE
                           WHEN s.plan_id='pro' AND s.status='active'
                                AND (s.current_period_end IS NULL OR s.current_period_end>?) THEN 2000
                           WHEN s.plan_id='business' AND s.status='active'
                                AND (s.current_period_end IS NULL OR s.current_period_end>?) THEN 10000
                           ELSE 50
                       END
                   ) + COALESCE(g.bonus_scans, 0)
               ), 0) AS capacity
               FROM users u
               LEFT JOIN subscriptions s
                   ON s.id=(SELECT MAX(s2.id) FROM subscriptions s2 WHERE s2.user_id=u.id)
               LEFT JOIN admin_scan_limit_overrides o ON o.user_id=u.id
               LEFT JOIN (
                   SELECT user_id, SUM(granted_scans) AS bonus_scans
                   FROM admin_scan_grants WHERE expires_at>? GROUP BY user_id
               ) g ON g.user_id=u.id
               WHERE u.is_active=1 AND LOWER(u.email)<>?""",
            (now.isoformat(), now.isoformat(), now.isoformat(), _owner_email()),
        ).fetchone()
        guest_accounts = db.execute(
            """SELECT COUNT(DISTINCT owner_id) FROM scan_usage
               WHERE owner_id NOT LIKE 'account:%' AND scanned_at>=?""",
            (month_start,),
        ).fetchone()[0]
    # Include guest identities as well as registered-account plan allowances.
    # One aggregate query keeps the 20-second admin refresh inexpensive.
    scan_capacity_monthly = max(10, int(capacity_row["capacity"] or 0) + int(guest_accounts or 0) * 10)

    scan_activity_7d = []
    for offset in range(6, -1, -1):
        day = (now.date() - timedelta(days=offset)).isoformat()
        counts = scan_counts.get(day, {"phishing": 0, "suspicious": 0, "legitimate": 0})
        scan_activity_7d.append({
            "day": day,
            **counts,
            "threats": counts["phishing"] + counts["suspicious"],
        })
    return jsonify({"success": True, "analytics": {
        "total_users": users, "active_users": active, "paid_subscribers": paid,
        "conversion_rate": round((paid / users * 100), 2) if users else 0,
        "lifetime_revenue": round(revenue, 2), "revenue_this_month": round(monthly, 2),
        "scans_this_month": scans, "scan_activity_7d": scan_activity_7d,
        "scan_capacity_monthly": scan_capacity_monthly, "payment_counts": {r["status"]: r["n"] for r in payment_counts},
        "currency_note": "Revenue is the sum of recorded transaction amounts; compare currencies separately where multiple currencies are used."
    }})


@admin_management_bp.get("/api/admin/management/security-events")
def admin_security_events():
    """Return a privacy-conscious feed of recent platform scan verdicts."""
    denied = _guard()
    if denied:
        return denied
    try:
        limit = min(max(int(request.args.get("limit", 8)), 1), 25)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid event limit."}), 400
    from backend.database.history_service import get_history_service
    get_history_service()  # Ensure the scan-history table exists on a fresh database.
    with auth_service.connection() as db:
        rows = db.execute("""SELECT id,url,domain,prediction,risk_score,detection_mode,scanned_at
            FROM scan_history ORDER BY id DESC LIMIT ?""", (limit,)).fetchall()
    events = []
    for row in rows:
        item = dict(row)
        prediction = str(item.get("prediction") or "UNKNOWN").upper()
        item["severity"] = "high" if prediction == "PHISHING" else "medium" if prediction == "SUSPICIOUS" else "info"
        item["title"] = "Phishing threat detected" if prediction == "PHISHING" else "Suspicious URL flagged" if prediction == "SUSPICIOUS" else "URL scan completed"
        events.append(item)
    return jsonify({"success": True, "events": events}), 200

@admin_management_bp.get("/api/admin/management/audit")
def management_audit():
    denied = _guard()
    if denied: return denied
    limit, offset = _page()
    if limit is None: return jsonify({"success": False, "error": "Invalid pagination."}), 400
    with auth_service.connection() as db:
        _ensure_tables(db)
        rows = db.execute(
            """SELECT a.id,a.actor_user_id,u.email AS actor_email,a.action,a.target_type,
                      a.target_id,a.details,a.created_at FROM admin_audit_log a
               LEFT JOIN users u ON u.id=a.actor_user_id ORDER BY a.id DESC LIMIT ? OFFSET ?""",
            (limit,offset),
        ).fetchall()
        total = db.execute("SELECT COUNT(*) FROM admin_audit_log").fetchone()[0]
    return jsonify({"success": True, "events": [dict(r) for r in rows], "total": total, "limit": limit, "offset": offset})


@admin_management_bp.post("/api/admin/management/audit/<int:event_id>/delete")
def delete_management_audit_event(event_id):
    """Allow the owner to remove one audit entry while retaining a deletion audit trail."""
    denied = _guard(True)
    if denied:
        return denied
    with auth_service.connection() as db:
        _ensure_tables(db)
        deleted = db.execute("DELETE FROM admin_audit_log WHERE id=?", (event_id,)).rowcount
        if not deleted:
            return jsonify({"success": False, "error": "Audit entry not found."}), 404
        _audit(db, "audit.entry_deleted", "audit_log", event_id, "Owner deleted one audit log entry.")
        total = db.execute("SELECT COUNT(*) FROM admin_audit_log").fetchone()[0]
    return jsonify({"success": True, "deleted": True, "total": int(total or 0)}), 200


@admin_management_bp.post("/api/admin/management/audit/delete-all")
def delete_all_management_audit_events():
    """Clear prior audit entries and retain a fresh record of the bulk deletion."""
    denied = _guard(True)
    if denied:
        return denied
    with auth_service.connection() as db:
        _ensure_tables(db)
        deleted = db.execute("DELETE FROM admin_audit_log").rowcount
        _audit(db, "audit.cleared", "audit_log", "all",
               f"Owner cleared the audit log ({int(deleted or 0)} prior entries).")
        total = db.execute("SELECT COUNT(*) FROM admin_audit_log").fetchone()[0]
    return jsonify({"success": True, "deleted_count": int(deleted or 0), "total": int(total or 0)}), 200


@admin_management_bp.post("/api/admin/management/inbox/delete-all")
def delete_all_admin_inbox_notifications():
    """Delete all notifications in the owner inbox and refresh unread counters."""
    denied = _guard(True)
    if denied:
        return denied
    with auth_service.connection() as db:
        _ensure_tables(db)
        deleted = db.execute("DELETE FROM admin_inbox_notifications").rowcount
    return jsonify({"success": True, "deleted_count": int(deleted or 0),
                    "unread_count": 0, "unread_subscription_request_count": 0}), 200


@admin_management_bp.post("/api/account/notifications/delete-all")
def delete_all_account_notifications():
    """Delete all notifications belonging only to the signed-in account."""
    user_id = session.get("account_id")
    if not isinstance(user_id, int) or user_id < 1:
        return jsonify({"success": False, "error": "Sign in to delete notifications."}), 401
    with auth_service.connection() as db:
        _ensure_tables(db)
        deleted = db.execute("DELETE FROM user_notifications WHERE user_id=?", (user_id,)).rowcount
    return jsonify({"success": True, "deleted_count": int(deleted or 0), "unread_count": 0}), 200


@admin_management_bp.get("/api/admin/management/subscriptions")
def management_subscriptions():
    denied = _guard()
    if denied: return denied
    limit, offset = _page()
    if limit is None: return jsonify({"success": False, "error": "Invalid pagination."}), 400
    with auth_service.connection() as db:
        rows = db.execute(
            """SELECT s.id,s.user_id,u.email,s.plan_id,s.status,s.started_at,s.current_period_end,
                      s.provider,s.created_at FROM subscriptions s JOIN users u ON u.id=s.user_id
               WHERE LOWER(u.email)<>? ORDER BY s.created_at DESC LIMIT ? OFFSET ?""", (_owner_email(),limit,offset)
        ).fetchall()
        total = db.execute("SELECT COUNT(*) FROM subscriptions s JOIN users u ON u.id=s.user_id WHERE LOWER(u.email)<>?", (_owner_email(),)).fetchone()[0]
    return jsonify({"success": True, "subscriptions": [dict(r) for r in rows], "total": total, "limit": limit, "offset": offset})


@admin_management_bp.post("/api/admin/management/subscriptions/<int:subscription_id>/delete")
def delete_subscription_record(subscription_id):
    denied = _guard(True)
    if denied: return denied
    with auth_service.connection() as db:
        _ensure_tables(db)
        row = db.execute("SELECT id,user_id,plan_id,status FROM subscriptions WHERE id=?", (subscription_id,)).fetchone()
        if not row: return jsonify({"success": False, "error": "Subscription record not found."}), 404
        db.execute("DELETE FROM subscriptions WHERE id=?", (subscription_id,))
        _audit(db, "subscription.record_deleted", "subscription", subscription_id,
               f"Deleted {row['plan_id']} subscription record (status: {row['status']}).")
    return jsonify({"success": True, "deleted": True, "subscription_id": subscription_id}), 200


@admin_management_bp.post("/api/admin/management/subscriptions/delete-all")
def delete_all_subscription_records():
    denied = _guard(True)
    if denied: return denied
    with auth_service.connection() as db:
        _ensure_tables(db)
        deleted = db.execute("DELETE FROM subscriptions").rowcount
        _audit(db, "subscription.records_deleted", "subscription", "all",
               f"Owner deleted all subscription lifecycle records ({int(deleted or 0)} records).")
    return jsonify({"success": True, "deleted_count": int(deleted or 0)}), 200


@admin_management_bp.post("/api/admin/management/subscriptions/<int:subscription_id>/cancel")
def cancel_subscription(subscription_id):
    denied = _guard(True)
    if denied: return denied
    data = _json()
    reason = data.get("reason", "")
    if not isinstance(reason,str) or len(reason.strip())<3 or len(reason)>200:
        return jsonify({"success": False, "error": "Provide a cancellation reason."}),400
    now=datetime.now(timezone.utc).isoformat()
    with auth_service.connection() as db:
        _ensure_tables(db)
        row=db.execute("""SELECT s.id,s.user_id,s.plan_id,u.email FROM subscriptions s
            JOIN users u ON u.id=s.user_id WHERE s.id=?""",(subscription_id,)).fetchone()
        if not row: return jsonify({"success":False,"error":"Subscription not found."}),404
        if row["email"].strip().lower() == _owner_email():
            return jsonify({"success":False,"error":"Owner is not a customer subscription."}),400
        db.execute("UPDATE subscriptions SET status='cancelled',updated_at=? WHERE id=?",(now,subscription_id))
        _audit(db,"subscription.cancelled","subscription",subscription_id,reason.strip())
        db.execute("INSERT INTO user_notifications(user_id,title,message,category,created_at) VALUES (?,?,?,?,?)",
                   (row["user_id"],"Subscription cancelled",f"Your {row['plan_id'].title()} subscription has been cancelled.", "subscription",now))
    return jsonify({"success":True,"subscription_id":subscription_id})


@admin_management_bp.post("/api/admin/management/notifications")
def send_user_notification():
    denied = _guard(True)
    if denied: return denied
    data=_json()
    user_id=data.get("user_id")
    title=data.get("title","")
    message=data.get("message","")
    category=data.get("category","account")
    if (isinstance(user_id,bool) or not isinstance(user_id,int) or not isinstance(title,str)
        or not 3<=len(title.strip())<=100 or not isinstance(message,str) or not 3<=len(message.strip())<=1000
        or category not in ("account","subscription","payment","security")):
        return jsonify({"success":False,"error":"Provide a valid user, title, message and category."}),400
    now=datetime.now(timezone.utc).isoformat()
    with auth_service.connection() as db:
        _ensure_tables(db)
        recipient=db.execute("SELECT email FROM users WHERE id=?",(user_id,)).fetchone()
        if not recipient: return jsonify({"success":False,"error":"User not found."}),404
        if recipient["email"].strip().lower() == _owner_email():
            return jsonify({"success":False,"error":"Customer notifications cannot target the owner."}),400
        db.execute("INSERT INTO user_notifications(user_id,title,message,category,created_at) VALUES (?,?,?,?,?)",
                   (user_id,title.strip(),message.strip(),category,now))
        _audit(db,"notification.created","user",user_id,title.strip())
    return jsonify({"success":True})


@admin_management_bp.get("/api/account/notifications")
def account_notifications():
    """Return the signed-in customer's own in-app notifications."""
    user_id = session.get("account_id")
    if not isinstance(user_id, int) or user_id < 1:
        return jsonify({"success": False, "error": "Sign in to view your notifications."}), 401

    with auth_service.connection() as db:
        _ensure_tables(db)
        rows = db.execute(
            """SELECT id,title,message,category,read_at,created_at,action_url
               FROM user_notifications WHERE user_id=? ORDER BY id DESC LIMIT 100""",
            (user_id,),
        ).fetchall()
        unread_count = db.execute(
            "SELECT COUNT(*) AS total FROM user_notifications WHERE user_id=? AND read_at IS NULL",
            (user_id,),
        ).fetchone()["total"]
    return jsonify({
        "success": True,
        "notifications": [dict(row) for row in rows],
        "unread_count": int(unread_count or 0),
    }), 200


@admin_management_bp.post("/api/account/notifications/<int:notification_id>/read")
def mark_account_notification_read(notification_id):
    user_id = session.get("account_id")
    if not isinstance(user_id, int) or user_id < 1:
        return jsonify({"success": False, "error": "Sign in to update your notifications."}), 401
    now = datetime.now(timezone.utc).isoformat()
    with auth_service.connection() as db:
        _ensure_tables(db)
        changed = db.execute(
            "UPDATE user_notifications SET read_at=? WHERE id=? AND user_id=? AND read_at IS NULL",
            (now, notification_id, user_id),
        ).rowcount
        unread_count = db.execute(
            "SELECT COUNT(*) AS total FROM user_notifications WHERE user_id=? AND read_at IS NULL",
            (user_id,),
        ).fetchone()["total"]
    return jsonify({"success": True, "updated": bool(changed), "unread_count": int(unread_count or 0)}), 200


@admin_management_bp.post("/api/account/notifications/<int:notification_id>/delete")
def delete_account_notification(notification_id):
    """Delete one notification belonging only to the signed-in customer."""
    user_id = session.get("account_id")
    if not isinstance(user_id, int) or user_id < 1:
        return jsonify({"success": False, "error": "Sign in to delete notifications."}), 401
    with auth_service.connection() as db:
        _ensure_tables(db)
        deleted = db.execute("DELETE FROM user_notifications WHERE id=? AND user_id=?", (notification_id, user_id)).rowcount
        unread = db.execute("SELECT COUNT(*) FROM user_notifications WHERE user_id=? AND read_at IS NULL", (user_id,)).fetchone()[0]
    if not deleted:
        return jsonify({"success": False, "error": "Notification not found."}), 404
    return jsonify({"success": True, "deleted": True, "unread_count": int(unread or 0)}), 200

@admin_management_bp.post("/api/account/notifications/read-all")
def mark_all_account_notifications_read():
    user_id = session.get("account_id")
    if not isinstance(user_id, int) or user_id < 1:
        return jsonify({"success": False, "error": "Sign in to update your notifications."}), 401
    now = datetime.now(timezone.utc).isoformat()
    with auth_service.connection() as db:
        _ensure_tables(db)
        db.execute(
            "UPDATE user_notifications SET read_at=? WHERE user_id=? AND read_at IS NULL",
            (now, user_id),
        )
    return jsonify({"success": True, "unread_count": 0}), 200


@admin_management_bp.get("/api/admin/management/inbox")
def admin_notification_inbox():
    denied = _guard()
    if denied:
        return denied
    try:
        limit = min(max(int(request.args.get("limit", 100)), 1), 200)
        offset = max(int(request.args.get("offset", 0)), 0)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid pagination."}), 400
    with auth_service.connection() as db:
        _ensure_tables(db)
        rows = db.execute("""SELECT n.id,n.user_id,u.email,n.event_type,n.title,n.message,
                    n.metadata_json,n.read_at,n.created_at
                FROM admin_inbox_notifications n
                LEFT JOIN users u ON u.id=n.user_id
                ORDER BY n.id DESC LIMIT ? OFFSET ?""", (limit, offset)).fetchall()
        unread = db.execute("SELECT COUNT(*) FROM admin_inbox_notifications WHERE read_at IS NULL").fetchone()[0]
        unread_subscription_requests = db.execute("SELECT COUNT(*) FROM admin_inbox_notifications WHERE read_at IS NULL AND event_type='subscription_request'").fetchone()[0]
        total = db.execute("SELECT COUNT(*) FROM admin_inbox_notifications").fetchone()[0]
    notifications = []
    for row in rows:
        item = dict(row)
        try:
            item["metadata"] = json.loads(item.pop("metadata_json") or "{}")
        except (TypeError, ValueError):
            item["metadata"] = {}
        notifications.append(item)
    return jsonify({"success": True, "notifications": notifications,
                    "unread_count": int(unread or 0),
                    "unread_subscription_request_count": int(unread_subscription_requests or 0),
                    "total": int(total or 0),
                    "limit": limit, "offset": offset}), 200


@admin_management_bp.post("/api/admin/management/inbox/<int:notification_id>/read")
def mark_admin_inbox_read(notification_id):
    denied = _guard(True)
    if denied:
        return denied
    now = datetime.now(timezone.utc).isoformat()
    with auth_service.connection() as db:
        _ensure_tables(db)
        changed = db.execute(
            "UPDATE admin_inbox_notifications SET read_at=? WHERE id=? AND read_at IS NULL",
            (now, notification_id),
        ).rowcount
        unread = db.execute("SELECT COUNT(*) FROM admin_inbox_notifications WHERE read_at IS NULL").fetchone()[0]
    return jsonify({"success": True, "updated": bool(changed), "unread_count": int(unread or 0)}), 200


@admin_management_bp.post("/api/admin/management/inbox/<int:notification_id>/delete")
def delete_admin_inbox_notification(notification_id):
    """Allow only the owner to delete an item from the admin inbox."""
    denied = _guard(True)
    if denied:
        return denied
    with auth_service.connection() as db:
        _ensure_tables(db)
        deleted = db.execute("DELETE FROM admin_inbox_notifications WHERE id=?", (notification_id,)).rowcount
        unread = db.execute("SELECT COUNT(*) FROM admin_inbox_notifications WHERE read_at IS NULL").fetchone()[0]
        unread_requests = db.execute("SELECT COUNT(*) FROM admin_inbox_notifications WHERE read_at IS NULL AND event_type='subscription_request'").fetchone()[0]
    if not deleted:
        return jsonify({"success": False, "error": "Notification not found."}), 404
    return jsonify({"success": True, "deleted": True, "unread_count": int(unread or 0), "unread_subscription_request_count": int(unread_requests or 0)}), 200

@admin_management_bp.get("/api/admin/management/notifications")
def list_user_notifications():
    denied = _guard()
    if denied: return denied
    try: user_id=int(request.args.get("user_id",""))
    except ValueError: return jsonify({"success":False,"error":"Valid user_id is required."}),400
    with auth_service.connection() as db:
        _ensure_tables(db)
        rows=db.execute("SELECT id,user_id,title,message,category,read_at,created_at FROM user_notifications WHERE user_id=? ORDER BY id DESC LIMIT 100",(user_id,)).fetchall()
    return jsonify({"success":True,"notifications":[dict(r) for r in rows]})




def _ensure_subscription_requests(db):
    db.execute("""CREATE TABLE IF NOT EXISTS subscription_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        plan_id TEXT NOT NULL CHECK(plan_id IN ('pro','business')),
        customer_name TEXT NOT NULL,
        customer_email TEXT NOT NULL,
        phone_number TEXT NOT NULL,
        payment_method TEXT NOT NULL,
        message TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','cancelled')),
        admin_note TEXT NOT NULL DEFAULT '',
        payment_reference TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        reviewed_at TEXT,
        reviewed_by INTEGER REFERENCES users(id),
        country_code TEXT NOT NULL DEFAULT 'US',
        country_name TEXT NOT NULL DEFAULT 'United States',
        local_currency TEXT NOT NULL DEFAULT 'USD',
        currency_code TEXT NOT NULL DEFAULT 'USD',
        base_amount_usd REAL NOT NULL DEFAULT 0,
        quoted_amount REAL NOT NULL DEFAULT 0,
        exchange_rate REAL NOT NULL DEFAULT 1,
        exchange_rate_updated_at TEXT NOT NULL DEFAULT '',
        exchange_rate_source TEXT NOT NULL DEFAULT ''
    )""")
    existing_columns = {row["name"] for row in db.execute("PRAGMA table_info(subscription_requests)").fetchall()}
    additions = {
        "country_code": "TEXT NOT NULL DEFAULT 'US'",
        "country_name": "TEXT NOT NULL DEFAULT 'United States'",
        "local_currency": "TEXT NOT NULL DEFAULT 'USD'",
        "currency_code": "TEXT NOT NULL DEFAULT 'USD'",
        "base_amount_usd": "REAL NOT NULL DEFAULT 0",
        "quoted_amount": "REAL NOT NULL DEFAULT 0",
        "exchange_rate": "REAL NOT NULL DEFAULT 1",
        "exchange_rate_updated_at": "TEXT NOT NULL DEFAULT ''",
        "exchange_rate_source": "TEXT NOT NULL DEFAULT ''",
        "local_amount": "REAL NOT NULL DEFAULT 0",
        "local_exchange_rate": "REAL NOT NULL DEFAULT 1",
        "payment_instructions": "TEXT NOT NULL DEFAULT ''",
        "payment_proof_reference": "TEXT NOT NULL DEFAULT ''",
        "payment_proof_note": "TEXT NOT NULL DEFAULT ''",
        "proof_submitted_at": "TEXT",
    }
    for column, definition in additions.items():
        if column not in existing_columns:
            db.execute(f"ALTER TABLE subscription_requests ADD COLUMN {column} {definition}")
    db.execute("CREATE INDEX IF NOT EXISTS idx_subscription_requests_status ON subscription_requests(status,created_at DESC)")


@admin_management_bp.get("/api/admin/management/subscription-requests")
def list_subscription_requests():
    denied = _guard()
    if denied: return denied
    limit, offset = _page()
    if limit is None: return jsonify({"success":False,"error":"Invalid pagination."}),400
    status = request.args.get("status","pending").lower()
    if status not in ("","pending","approved","rejected","cancelled"):
        return jsonify({"success":False,"error":"Invalid request status."}),400
    clauses = ["LOWER(u.email)<>?"]
    args = [_owner_email()]
    if status:
        clauses.append("r.status=?")
        args.append(status)
    where = " WHERE " + " AND ".join(clauses)
    with auth_service.connection() as db:
        _ensure_subscription_requests(db)
        rows = db.execute(f"""SELECT r.id,r.user_id,r.plan_id,r.customer_name,r.customer_email,
            r.phone_number,r.payment_method,r.message,r.status,r.admin_note,r.payment_reference,
            r.created_at,r.updated_at,r.reviewed_at,r.country_code,r.country_name,
            r.local_currency,r.currency_code,r.base_amount_usd,r.quoted_amount,
            r.exchange_rate,r.exchange_rate_updated_at,r.exchange_rate_source,
            r.local_amount,r.local_exchange_rate,r.payment_instructions,
            r.payment_proof_reference,r.payment_proof_note,r.proof_submitted_at,
            u.is_active,COALESCE(s.plan_id,'free') AS current_plan
            FROM subscription_requests r JOIN users u ON u.id=r.user_id
            LEFT JOIN subscriptions s ON s.id=(SELECT MAX(s2.id) FROM subscriptions s2 WHERE s2.user_id=u.id)
            {where} ORDER BY CASE r.status WHEN 'pending' THEN 0 ELSE 1 END,r.created_at DESC
            LIMIT ? OFFSET ?""", (*args,limit,offset)).fetchall()
        total = db.execute(f"SELECT COUNT(*) FROM subscription_requests r JOIN users u ON u.id=r.user_id{where}",args).fetchone()[0]
        pending = db.execute("SELECT COUNT(*) FROM subscription_requests WHERE status='pending'").fetchone()[0]
    return jsonify({"success":True,"requests":[dict(x) for x in rows],"total":total,"pending_count":pending,"limit":limit,"offset":offset})


@admin_management_bp.post("/api/admin/management/subscription-requests/<int:request_id>/instructions")
def send_subscription_payment_instructions(request_id):
    denied = _guard(True)
    if denied:
        return denied
    data = _json()
    instructions = data.get("instructions", "")
    if not isinstance(instructions, str) or not 10 <= len(instructions.strip()) <= 3000:
        return jsonify({"success": False, "error": "Payment instructions must contain 10–3,000 characters."}), 400
    stamp = datetime.now(timezone.utc).isoformat()
    with auth_service.connection() as db:
        _ensure_tables(db)
        _ensure_subscription_requests(db)
        row = db.execute(
            """SELECT r.id,r.user_id,r.plan_id,r.status,r.payment_method,r.customer_email,u.email
               FROM subscription_requests r JOIN users u ON u.id=r.user_id WHERE r.id=?""",
            (request_id,),
        ).fetchone()
        if not row:
            return jsonify({"success": False, "error": "Subscription request not found."}), 404
        if row["status"] != "pending":
            return jsonify({"success": False, "error": "Payment instructions can only be sent for pending requests."}), 409
        if row["customer_email"].strip().lower() != row["email"].strip().lower():
            return jsonify({"success": False, "error": "Customer email no longer matches the account."}), 409
        db.execute(
            "UPDATE subscription_requests SET payment_instructions=?,updated_at=? WHERE id=?",
            (instructions.strip(), stamp, request_id),
        )
        db.execute(
            """INSERT INTO user_notifications(user_id,title,message,category,created_at,action_url)
               VALUES (?,?,?,?,?,?)""",
            (row["user_id"], "Payment instructions are ready",
             "PhishGuard has sent your payment instructions for subscription request #" +
             str(request_id) + ". Open the payment instructions to review them and submit your payment reference.",
             "payment", stamp, "/subscription/request/" + str(request_id) + "/payment"),
        )
        db.execute(
            """INSERT INTO admin_inbox_notifications
               (user_id,event_type,title,message,metadata_json,created_at)
               VALUES (?,?,?,?,?,?)""",
            (row["user_id"], "payment_instructions_sent", "Payment instructions sent",
             "Payment instructions sent to " + row["customer_email"] + " for request #" + str(request_id) + ".",
             json.dumps({"request_id": request_id, "payment_method": row["payment_method"]}), stamp),
        )
        _audit(db, "subscription.payment_instructions_sent", "subscription_request",
               request_id, "Payment instructions sent for " + row["payment_method"])
    return jsonify({"success": True, "request_id": request_id,
                    "payment_url": "/subscription/request/" + str(request_id) + "/payment"}), 200


@admin_management_bp.post("/api/admin/management/subscription-requests/<int:request_id>/approve")
def approve_subscription_request(request_id):
    denied = _guard(True)
    if denied: return denied
    data = _json()
    confirmed = data.get("payment_confirmed")
    reference = data.get("payment_reference","")
    note = data.get("admin_note","")
    payment_amount = data.get("payment_amount")
    payment_currency = data.get("payment_currency")
    if confirmed is not True:
        return jsonify({"success":False,"error":"Confirm that you independently verified the payment before activating this subscription."}),400
    if not isinstance(reference,str) or len(reference.strip())<3 or len(reference)>120:
        return jsonify({"success":False,"error":"Enter the payment transaction reference or a clear cash/manual payment record."}),400
    if not isinstance(note,str) or len(note)>500:
        return jsonify({"success":False,"error":"Admin note must be 500 characters or fewer."}),400
    now_dt = datetime.now(timezone.utc)
    stamp = now_dt.isoformat()
    with auth_service.connection() as db:
        _ensure_tables(db)
        _ensure_subscription_requests(db)
        row = db.execute("""SELECT r.*,u.email,u.is_active FROM subscription_requests r
            JOIN users u ON u.id=r.user_id WHERE r.id=?""",(request_id,)).fetchone()
        if not row: return jsonify({"success":False,"error":"Subscription request not found."}),404
        if row["status"] != "pending":
            return jsonify({"success":False,"error":"This request has already been reviewed."}),409
        if not row["is_active"] or row["customer_email"].lower() != row["email"].lower():
            return jsonify({"success":False,"error":"Customer account is inactive or no longer matches the request."}),409
        if payment_amount is None:
            payment_amount = row["quoted_amount"] or {"pro": 7.45, "business": 24.45}[row["plan_id"]]
        if payment_currency is None or not str(payment_currency).strip():
            payment_currency = row["currency_code"] or "USD"
        try:
            payment_amount = float(payment_amount)
        except (TypeError, ValueError):
            return jsonify({"success":False,"error":"Enter the actual amount received."}),400
        if not 0 < payment_amount <= 100000000 or not isinstance(payment_currency, str) or not re.fullmatch(r"[A-Z]{3}", payment_currency.strip().upper()):
            return jsonify({"success":False,"error":"Enter a valid positive payment amount and 3-letter currency code."}),400
        payment_currency = payment_currency.strip().upper()
        months = 1 if row["plan_id"]=="pro" else 7
        index = now_dt.month - 1 + months
        year, month = now_dt.year + index // 12, index % 12 + 1
        end = now_dt.replace(year=year,month=month,day=min(now_dt.day,calendar.monthrange(year,month)[1])).isoformat()
        db.execute("UPDATE subscriptions SET status='cancelled',updated_at=? WHERE user_id=? AND status='active'",(stamp,row["user_id"]))
        db.execute("""INSERT INTO subscriptions(user_id,plan_id,status,billing_interval_months,started_at,
            current_period_end,provider,provider_subscription_id,created_at,updated_at)
            VALUES (?,?,'active',?,?,?,'admin_manual',?,?,?)""",
            (row["user_id"],row["plan_id"],months,stamp,end,f"manual-request-{request_id}-{secrets.token_hex(8)}",stamp,stamp))
        # Record the owner-verified manual payment in customer payment history.
        payment_ref = f"manual-subscription-{request_id}-{secrets.token_hex(6)}"
        db.execute("""INSERT INTO payment_transactions
            (user_id,plan_id,tx_ref,amount,currency,payment_method,status,provider,created_at,updated_at)
            VALUES (?,?,?,?,?,?,'successful','admin_manual',?,?)""",
            (row["user_id"],row["plan_id"],payment_ref,payment_amount,payment_currency,
             row["payment_method"],stamp,stamp))
        db.execute("""UPDATE subscription_requests SET status='approved',payment_reference=?,admin_note=?,
            reviewed_at=?,reviewed_by=?,updated_at=? WHERE id=?""",
            (reference.strip(),note.strip(),stamp,session["phishguard_admin_user_id"],stamp,request_id))
        _audit(db,"subscription.request_approved","subscription_request",request_id,
            f"{row['plan_id']} activated for user {row['user_id']}; payment ref: {reference.strip()}")
        db.execute("INSERT INTO user_notifications(user_id,title,message,category,created_at) VALUES (?,?,?,?,?)",
            (row["user_id"],"Paid subscription activated",
             f"Your {row['plan_id'].title()} subscription is active until {end[:10]}. Thank you for choosing PhishGuard.",
             "subscription",stamp))
        customer_email = row["customer_email"]
        plan_id = row["plan_id"]
    try:
        from backend.services.email_service import send_subscription_activated_email
        send_subscription_activated_email(customer_email,plan_id,end)
    except Exception:
        pass
    return jsonify({"success":True,"request_id":request_id,"user_id":row["user_id"],"plan_id":plan_id,"current_period_end":end}),200


@admin_management_bp.post("/api/admin/management/subscription-requests/<int:request_id>/reject")
def reject_subscription_request(request_id):
    denied = _guard(True)
    if denied: return denied
    data = _json()
    note = data.get("admin_note","")
    if not isinstance(note,str) or len(note.strip())<3 or len(note)>500:
        return jsonify({"success":False,"error":"Provide a reason between 3 and 500 characters."}),400
    stamp = datetime.now(timezone.utc).isoformat()
    with auth_service.connection() as db:
        _ensure_tables(db)
        _ensure_subscription_requests(db)
        row = db.execute("SELECT * FROM subscription_requests WHERE id=?",(request_id,)).fetchone()
        if not row: return jsonify({"success":False,"error":"Request not found."}),404
        if row["status"]!="pending": return jsonify({"success":False,"error":"This request has already been reviewed."}),409
        db.execute("UPDATE subscription_requests SET status='rejected',admin_note=?,reviewed_at=?,reviewed_by=?,updated_at=? WHERE id=?",
            (note.strip(),stamp,session["phishguard_admin_user_id"],stamp,request_id))
        _audit(db,"subscription.request_rejected","subscription_request",request_id,note.strip())
        db.execute("INSERT INTO user_notifications(user_id,title,message,category,created_at) VALUES (?,?,?,?,?)",
            (row["user_id"],"Subscription request update",f"Your {row['plan_id'].title()} request was not approved. Please contact PhishGuard support for details.","subscription",stamp))
        customer_email=row["customer_email"]; plan_id=row["plan_id"]
    try:
        from backend.services.email_service import send_subscription_request_status_email
        send_subscription_request_status_email(customer_email,plan_id,"rejected",note.strip())
    except Exception:
        pass
    return jsonify({"success":True,"request_id":request_id,"status":"rejected"}),200


@admin_management_bp.post("/api/admin/management/subscription-requests/<int:request_id>/reply")
def reply_to_subscription_request(request_id):
    """Send an owner-written customer email and persist the same message in-app."""
    denied = _guard(True)
    if denied:
        return denied
    data = _json()
    subject = data.get("subject", "")
    message = data.get("message", "")
    if not isinstance(subject, str) or not 5 <= len(subject.strip()) <= 160:
        return jsonify({"success": False, "error": "Email subject must contain 5–160 characters."}), 400
    if not isinstance(message, str) or not 10 <= len(message.strip()) <= 5000:
        return jsonify({"success": False, "error": "Email message must contain 10–5,000 characters."}), 400

    with auth_service.connection() as db:
        _ensure_tables(db)
        _ensure_subscription_requests(db)
        row = db.execute(
            """SELECT r.id,r.user_id,r.plan_id,r.customer_email,r.status,u.email
               FROM subscription_requests r JOIN users u ON u.id=r.user_id
               WHERE r.id=?""", (request_id,)
        ).fetchone()
        if not row:
            return jsonify({"success": False, "error": "Subscription request not found."}), 404
        if row["customer_email"].strip().lower() != row["email"].strip().lower():
            return jsonify({"success": False, "error": "Customer email no longer matches the account."}), 409
        recipient = row["customer_email"]
        user_id = row["user_id"]
        plan_id = row["plan_id"]

    from backend.services.email_service import send_owner_customer_email
    sent = send_owner_customer_email(recipient, subject.strip(), message.strip())
    stamp = datetime.now(timezone.utc).isoformat()
    with auth_service.connection() as db:
        db.execute(
            """INSERT INTO user_notifications(user_id,title,message,category,created_at)
               VALUES (?,?,?,?,?)""",
            (user_id, subject.strip(), message.strip(), "subscription", stamp),
        )
        _audit(db, "subscription.customer_email_sent" if sent else "subscription.customer_email_prepared",
               "subscription_request", request_id,
               f"Email {'sent' if sent else 'prepared for manual delivery'}: {subject.strip()}")
    from urllib.parse import urlencode
    mailto_url = "mailto:" + recipient + "?" + urlencode({"subject": subject.strip(), "body": message.strip()})
    return jsonify({
        "success": True, "email_sent": bool(sent), "mailto_url": mailto_url,
        "message": "Email sent and account notification saved." if sent
                   else "Message saved to the customer's account. SMTP is unavailable; send the prepared email manually."
    }), 200


@admin_management_bp.get("/api/admin/management/monetization")
def management_monetization():
    """Expose safe provider readiness details to the authenticated owner only."""
    denied = _guard()
    if denied:
        return denied
    publisher_id = os.getenv("ADSENSE_CLIENT_ID", "").strip()
    slot_id = os.getenv("ADSENSE_SLOT_ID", "").strip()
    approved = os.getenv("ADSENSE_APPROVED", "").strip().lower() in ("1", "true", "yes", "on")
    requested = os.getenv("ADS_ENABLED", "").strip().lower() in ("1", "true", "yes", "on")
    consent_configured = os.getenv("ADS_CONSENT_CONFIGURED", "").strip().lower() in ("1", "true", "yes", "on")
    publisher_valid = bool(re.fullmatch(r"ca-pub-[0-9]{10,30}", publisher_id))
    slot_valid = bool(re.fullmatch(r"[0-9]{5,30}", slot_id))
    ads_ready = approved and requested and consent_configured and publisher_valid and slot_valid
    return jsonify({
        "success": True,
        "ads": {
            "approved": approved,
            "enabled_requested": requested,
            "consent_platform_configured": consent_configured,
            "publisher_id_configured": publisher_valid,
            "slot_configured": slot_valid,
            "ads_txt_endpoint_configured": publisher_valid,
            "ready": ads_ready,
        },
        "billing_model": "manual_owner_approval",
        "automated_checkout_enabled": False,
    }), 200
