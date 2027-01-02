"""Advanced email and QR phishing analysis endpoints.

These endpoints inspect supplied content only. They never open links decoded
from email or QR images and never execute uploaded content.
"""
from __future__ import annotations

import io
import logging

import cv2
import numpy as np
from flask import Blueprint, jsonify, request

from backend.services.email_analyzer import analyze_email
from backend.routes.prediction import validate_url
from backend.services.hybrid_service import get_hybrid_service
from backend.services.user_identity import get_current_user_id
from backend.routes.prediction import _scan_rate_limit_exceeded, _rate_limit_response

logger = logging.getLogger(__name__)
advanced_security_bp = Blueprint("advanced_security", __name__)

MAX_QR_BYTES = 2 * 1024 * 1024
MAX_IMAGE_PIXELS = 12_000_000
ALLOWED_IMAGE_FORMATS = {"PNG", "JPEG", "WEBP"}


@advanced_security_bp.post("/api/security/email/analyze")
def analyze_email_message():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"success": False, "error": "A JSON object is required."}), 400
    raw_message = payload.get("message")
    if not isinstance(raw_message, str):
        return jsonify({"success": False, "error": "The message field must contain raw email text."}), 400
    try:
        owner_id = get_current_user_id()
        if _scan_rate_limit_exceeded(owner_id, request.remote_addr):
            return _rate_limit_response()
        return jsonify({"success": True, "data": analyze_email(raw_message)}), 200
    except (ValueError, TypeError) as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    except Exception:
        logger.exception("Email phishing analysis failed")
        return jsonify({"success": False, "error": "Email analysis failed.", "code": "EMAIL_ANALYSIS_FAILED"}), 500


@advanced_security_bp.post("/api/security/qr/analyze")
def analyze_qr_image():
    upload = request.files.get("image")
    if upload is None or not upload.filename:
        return jsonify({"success": False, "error": "Upload a QR-code image in the image field."}), 400

    raw = upload.stream.read(MAX_QR_BYTES + 1)
    if not raw:
        return jsonify({"success": False, "error": "The uploaded image is empty."}), 400
    if len(raw) > MAX_QR_BYTES:
        return jsonify({"success": False, "error": "QR image exceeds the 2 MB limit."}), 413

    try:
        owner_id = get_current_user_id()
        if _scan_rate_limit_exceeded(owner_id, request.remote_addr):
            return _rate_limit_response()

        encoded = np.frombuffer(raw, dtype=np.uint8)
        image = cv2.imdecode(encoded, cv2.IMREAD_COLOR)
        if image is None or image.size == 0:
            return jsonify({"success": False, "error": "The upload is not a supported PNG, JPEG or WebP image."}), 400
        height, width = image.shape[:2]
        if width <= 0 or height <= 0 or width * height > MAX_IMAGE_PIXELS:
            return jsonify({"success": False, "error": "Image dimensions exceed the 12-megapixel safety limit."}), 413

        detector = cv2.QRCodeDetector()
        decoded, points, _ = detector.detectAndDecode(image)
        if not decoded:
            return jsonify({"success": False, "error": "No readable QR code was found in the image."}), 422

        valid, validation_error = validate_url(decoded)
        if not valid:
            return jsonify({
                "success": True,
                "data": {
                    "analysis_type": "qr_code_phishing",
                    "verdict": "SUSPICIOUS",
                    "decoded_content": decoded[:2048],
                    "url_valid": False,
                    "validation_message": validation_error,
                    "destination_opened": False,
                    "message": "The QR code does not contain a supported web URL.",
                },
            }), 200

        analysis = get_hybrid_service().analyze(decoded.strip(), online=True)
        return jsonify({
            "success": True,
            "data": {
                "analysis_type": "qr_code_phishing",
                "decoded_content": decoded[:2048],
                "destination_opened": False,
                "url_valid": True,
                "url_analysis": analysis,
                "verdict": analysis.get("final_prediction", "SUSPICIOUS"),
                "risk_score": analysis.get("final_risk_score", 0),
                "message": "The QR destination was analyzed without opening it.",
            },
        }), 200
    except Exception:
        logger.exception("QR phishing analysis failed")
        return jsonify({"success": False, "error": "QR analysis failed.", "code": "QR_ANALYSIS_FAILED"}), 500
