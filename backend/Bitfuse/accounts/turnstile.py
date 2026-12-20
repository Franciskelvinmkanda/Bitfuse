import logging
import requests
from django.conf import settings
from rest_framework.exceptions import ValidationError

logger = logging.getLogger(__name__)
SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


def verify_turnstile(token: str | None, expected_action: str, request_ip: str | None = None) -> bool:
    """Verify a single-use Cloudflare Turnstile token before the protected action."""
    secret = getattr(settings, "TURNSTILE_SECRET", "")
    allowed_hostnames = set(getattr(settings, "TURNSTILE_ALLOWED_HOSTNAMES", []))

    if not isinstance(token, str) or not token.strip() or len(token) > 2048:
        raise ValidationError({"detail": "Please complete the security check and try again."})
    if not secret or not allowed_hostnames:
        logger.error("turnstile_not_configured: secret or hostname allowlist is missing")
        raise ValidationError({"detail": "Security verification is temporarily unavailable. Please try again later."})

    data = {"secret": secret, "response": token.strip()}
    if request_ip:
        data["remoteip"] = request_ip

    try:
        response = requests.post(SITEVERIFY_URL, data=data, timeout=(3.0, 5.0))
        response.raise_for_status()
        result = response.json()
        if not isinstance(result, dict):
            raise ValueError("Invalid Siteverify response")
    except (requests.RequestException, ValueError, TypeError) as exc:
        logger.error("turnstile_siteverify_unavailable: %s", type(exc).__name__)
        raise ValidationError({"detail": "We couldn't verify this request. Please try again."})

    if (
        result.get("success") is not True
        or result.get("action") != expected_action
        or result.get("hostname") not in allowed_hostnames
    ):
        logger.warning(
            "turnstile_verification_failed: action_match=%s hostname_allowed=%s",
            result.get("action") == expected_action,
            result.get("hostname") in allowed_hostnames,
        )
        raise ValidationError({"detail": "We couldn't verify this request. Please try again."})

    return True
