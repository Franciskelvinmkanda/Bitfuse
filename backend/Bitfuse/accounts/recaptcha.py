"""Cloudflare Turnstile server-side verification.

The legacy module/function names are retained temporarily so existing endpoint
imports remain stable. Tokens are verified only by the backend and are
single-use according to Cloudflare Siteverify.
"""
import logging

import requests
from django.conf import settings
from rest_framework.exceptions import ValidationError

logger = logging.getLogger(__name__)

TURNSTILE_SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
DEV_ALLOWED_HOSTNAMES = {"localhost", "127.0.0.1", "testserver"}


def get_client_ip(request) -> str | None:
    """Extract the first forwarded IP, falling back to the remote address."""
    if not request:
        return None
    forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
    if forwarded_for:
        return forwarded_for.split(",", 1)[0].strip() or None
    return request.META.get("REMOTE_ADDR")


def verify_turnstile(
    token: str | None,
    expected_action: str | None = None,
    request_ip: str | None = None,
) -> bool:
    """Verify a Turnstile token, action and frontend hostname.

    Missing/invalid tokens, configuration errors and upstream failures all
    fail closed before the protected view can perform its existing action.
    """
    if not getattr(settings, "TURNSTILE_ENABLED", not getattr(settings, "DEBUG", False)):
        if getattr(settings, "DEBUG", False) or getattr(settings, "TESTING", False):
            logger.warning("Turnstile is disabled in a non-production environment.")
            return True
        raise ValidationError({"detail": "We couldn't verify this request. Please try again."})

    if not isinstance(token, str) or not token.strip() or len(token) > 2048:
        raise ValidationError({"detail": "Turnstile verification is required."})

    secret = getattr(settings, "TURNSTILE_SECRET", "")
    if not isinstance(secret, str) or not secret.strip():
        logger.error("Turnstile is enabled but TURNSTILE_SECRET is not configured.")
        raise ValidationError({"detail": "We couldn't verify this request. Please try again."})

    payload = {"secret": secret, "response": token.strip()}
    if request_ip:
        payload["remoteip"] = request_ip

    try:
        response = requests.post(
            TURNSTILE_SITEVERIFY_URL,
            data=payload,
            timeout=(3.0, 5.0),
        )
        response.raise_for_status()
        result = response.json()
    except (requests.RequestException, ValueError, TypeError) as exc:
        logger.warning("Turnstile Siteverify unavailable or returned invalid data: %s", exc)
        raise ValidationError({"detail": "We couldn't verify this request. Please try again."})

    if not isinstance(result, dict) or result.get("success") is not True:
        logger.warning("Turnstile verification rejected the submitted token.")
        raise ValidationError({"detail": "We couldn't verify this request. Please try again."})

    returned_action = result.get("action")
    if expected_action and returned_action != expected_action:
        logger.warning("Turnstile action mismatch for protected request.")
        raise ValidationError({"detail": "We couldn't verify this request. Please try again."})

    hostname = result.get("hostname")
    if not isinstance(hostname, str):
        raise ValidationError({"detail": "We couldn't verify this request. Please try again."})

    allowed_hostnames = {
        item.strip().lower()
        for item in getattr(settings, "TURNSTILE_ALLOWED_HOSTNAMES", [])
        if isinstance(item, str) and item.strip()
    }
    if getattr(settings, "DEBUG", False) or getattr(settings, "TESTING", False):
        allowed_hostnames.update(DEV_ALLOWED_HOSTNAMES)

    if hostname.lower() not in allowed_hostnames:
        logger.warning("Turnstile hostname mismatch for protected request.")
        raise ValidationError({"detail": "We couldn't verify this request. Please try again."})

    logger.info("Turnstile verification passed for action %s.", expected_action or "unspecified")
    return True


# Preserve existing imports while the frontend changes to the Turnstile widget.
def verify_recaptcha(
    token: str | None,
    expected_action: str | None = None,
    is_financial: bool = False,
    request_ip: str | None = None,
) -> bool:
    return verify_turnstile(
        token=token,
        expected_action=expected_action,
        request_ip=request_ip,
    )
