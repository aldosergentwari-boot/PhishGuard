"""Versioned developer API and account-scoped key management."""
import secrets

from flask import Blueprint, jsonify, request, session

from backend.database.auth_service import auth_service
from backend.services.developer_api import (
    authenticate_api_key, create_api_key, get_api_usage, list_api_keys,
    record_api_event, revoke_api_key,
)
from backend.routes.prediction import (
    _rate_limit_response, _scan_rate_limit_exceeded, parse_mode, validate_url,
)
from backend.services.hybrid_service import get_hybrid_service
from backend.database.history_service import get_history_service
from backend.services.plan_service import can_scan, get_account_plan
from backend.services.user_identity import get_current_user_id

developer_api_bp = Blueprint("developer_api", __name__)


def _account_id():
    user_id = session.get("account_id")
    if not isinstance(user_id, int) or user_id < 1:
        return None
    user = auth_service.get_user(user_id)
    if not user or not user.get("is_active") or not user.get("email_verified"):
        return None
    return user_id


def _bearer_token():
    header = request.headers.get("Authorization", "")
    scheme, separator, token = header.partition(" ")
    if not separator or scheme.lower() != "bearer" or not token or " " in token:
        return None
    return token


@developer_api_bp.get("/api/developer/keys")
def developer_keys():
    user_id = _account_id()
    if not user_id:
        return jsonify({"success": False, "error": "Verified account sign-in required."}), 401
    return jsonify({"success": True, "data": list_api_keys(user_id)}), 200


@developer_api_bp.post("/api/developer/keys")
def create_developer_key():
    user_id = _account_id()
    if not user_id:
        return jsonify({"success": False, "error": "Verified account sign-in required."}), 401
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"success": False, "error": "A JSON object is required."}), 400
    try:
        result = create_api_key(user_id, payload.get("name"), payload.get("expires_in_days", 90))
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    return jsonify({"success": True, "data": result,
                    "message": "Copy this API key now. It will not be shown again."}), 201


@developer_api_bp.delete("/api/developer/keys/<int:key_id>")
def revoke_developer_key(key_id):
    user_id = _account_id()
    if not user_id:
        return jsonify({"success": False, "error": "Verified account sign-in required."}), 401
    if not revoke_api_key(user_id, key_id):
        return jsonify({"success": False, "error": "API key not found or already revoked."}), 404
    return jsonify({"success": True, "message": "API key revoked."}), 200


@developer_api_bp.get("/api/developer/usage")
def developer_usage():
    user_id = _account_id()
    if not user_id:
        return jsonify({"success": False, "error": "Verified account sign-in required."}), 401
    return jsonify({"success": True, "data": get_api_usage(user_id)}), 200


@developer_api_bp.post("/api/v1/scan")
def developer_scan():
    request_id = secrets.token_hex(12)
    credential = authenticate_api_key(_bearer_token())
    if not credential:
        return jsonify({"success": False, "error": "A valid, active API key is required.",
                        "code": "INVALID_API_KEY", "request_id": request_id}), 401
    user_id = credential["user_id"]
    if "scan:create" not in credential["scopes"]:
        record_api_event(credential["id"], user_id, "scan", 403, request_id)
        return jsonify({"success": False, "error": "API key does not have scan:create scope.",
                        "code": "INSUFFICIENT_SCOPE", "request_id": request_id}), 403
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        record_api_event(credential["id"], user_id, "scan", 400, request_id)
        return jsonify({"success": False, "error": "A JSON object is required.",
                        "request_id": request_id}), 400
    url = payload.get("url")
    valid, error = validate_url(url)
    if not valid:
        record_api_event(credential["id"], user_id, "scan", 400, request_id)
        return jsonify({"success": False, "error": error, "request_id": request_id}), 400
    online, mode_error = parse_mode(payload)
    if mode_error:
        record_api_event(credential["id"], user_id, "scan", 400, request_id)
        return jsonify({"success": False, "error": mode_error, "request_id": request_id}), 400
    owner_id = f"account:{user_id}"
    if _scan_rate_limit_exceeded(owner_id, request.remote_addr):
        record_api_event(credential["id"], user_id, "scan", 429, request_id)
        response, status = _rate_limit_response()
        response.headers["X-Request-ID"] = request_id
        return response, status
    plan_id = get_account_plan(user_id)["plan_id"]
    allowed, usage = can_scan(owner_id, plan_id)
    if not allowed:
        record_api_event(credential["id"], user_id, "scan", 429, request_id)
        return jsonify({"success": False, "error": "Monthly scan limit reached.",
                        "code": "SCAN_LIMIT_REACHED", "usage": usage,
                        "request_id": request_id}), 429
    try:
        analysis = get_hybrid_service().analyze(url.strip(), online=online)
        scan_id = get_history_service().save_scan(analysis, owner_id=owner_id)
        record_api_event(credential["id"], user_id, "scan", 200, request_id)
        return jsonify({"success": True, "request_id": request_id,
                        "data": {"scan_id": scan_id,
                                 "verdict": analysis.get("final_prediction"),
                                 "risk_score": analysis.get("final_risk_score"),
                                 "decision_sources": analysis.get("decision_sources", []),
                                 "indicators": analysis.get("indicators", [])}}), 200
    except Exception:
        record_api_event(credential["id"], user_id, "scan", 500, request_id)
        return jsonify({"success": False, "error": "URL analysis failed.",
                        "code": "ANALYSIS_FAILED", "request_id": request_id}), 500
