from unittest import mock

import requests
from django.test import TestCase, override_settings
from rest_framework.exceptions import ValidationError

from accounts.recaptcha import (
    TURNSTILE_SITEVERIFY_URL,
    verify_turnstile,
)


@override_settings(
    TURNSTILE_ENABLED=True,
    TURNSTILE_SECRET="test-secret",
    TURNSTILE_ALLOWED_HOSTNAMES=["bitfuse.mw", "www.bitfuse.mw"],
    DEBUG=False,
    TESTING=False,
)
class TurnstileVerificationTests(TestCase):
    def _response(self, **overrides):
        payload = {
            "success": True,
            "action": "login",
            "hostname": "bitfuse.mw",
            "challenge_ts": "2026-12-20T10:00:00Z",
            "cdata": "",
        }
        payload.update(overrides)
        response = mock.MagicMock()
        response.json.return_value = payload
        response.raise_for_status.return_value = None
        return response

    @mock.patch("accounts.recaptcha.requests.post")
    def test_accepts_valid_token_and_checks_action_and_hostname(self, post):
        post.return_value = self._response()
        self.assertTrue(verify_turnstile("valid-token", expected_action="login"))
        post.assert_called_once_with(
            TURNSTILE_SITEVERIFY_URL,
            data={"secret": "test-secret", "response": "valid-token"},
            timeout=(3.0, 5.0),
        )

    @mock.patch("accounts.recaptcha.requests.post")
    def test_passes_client_ip_to_siteverify(self, post):
        post.return_value = self._response()
        verify_turnstile("valid-token", expected_action="login", request_ip="203.0.113.10")
        self.assertEqual(post.call_args.kwargs["data"]["remoteip"], "203.0.113.10")

    def test_missing_token_is_rejected_without_network_call(self):
        with mock.patch("accounts.recaptcha.requests.post") as post:
            with self.assertRaises(ValidationError):
                verify_turnstile("", expected_action="login")
            post.assert_not_called()

    def test_oversized_token_is_rejected(self):
        with self.assertRaises(ValidationError):
            verify_turnstile("x" * 2049, expected_action="login")

    @mock.patch("accounts.recaptcha.requests.post")
    def test_siteverify_rejection_fails_closed(self, post):
        post.return_value = self._response(success=False)
        with self.assertRaises(ValidationError):
            verify_turnstile("invalid-token", expected_action="login")

    @mock.patch("accounts.recaptcha.requests.post")
    def test_expired_or_replayed_token_fails_closed(self, post):
        post.return_value = self._response(success=False, **{"error-codes": ["timeout-or-duplicate"]})
        with self.assertRaises(ValidationError):
            verify_turnstile("expired-or-replayed-token", expected_action="login")

    @mock.patch("accounts.recaptcha.requests.post")
    def test_action_mismatch_fails_closed(self, post):
        post.return_value = self._response(action="register")
        with self.assertRaises(ValidationError):
            verify_turnstile("valid-token", expected_action="login")

    @mock.patch("accounts.recaptcha.requests.post")
    def test_hostname_mismatch_fails_closed(self, post):
        post.return_value = self._response(hostname="attacker.example")
        with self.assertRaises(ValidationError):
            verify_turnstile("valid-token", expected_action="login")

    @mock.patch("accounts.recaptcha.requests.post")
    def test_timeout_fails_closed(self, post):
        post.side_effect = requests.Timeout("siteverify timeout")
        with self.assertRaises(ValidationError):
            verify_turnstile("valid-token", expected_action="login")

    @mock.patch("accounts.recaptcha.requests.post")
    def test_non_json_response_fails_closed(self, post):
        response = mock.MagicMock()
        response.raise_for_status.return_value = None
        response.json.side_effect = ValueError("invalid JSON")
        post.return_value = response
        with self.assertRaises(ValidationError):
            verify_turnstile("valid-token", expected_action="login")

    @override_settings(TURNSTILE_SECRET="")
    def test_missing_secret_fails_closed(self):
        with self.assertRaises(ValidationError):
            verify_turnstile("valid-token", expected_action="login")

    @override_settings(TURNSTILE_ENABLED=False, DEBUG=True)
    def test_explicit_development_bypass_remains_available(self):
        self.assertTrue(verify_turnstile("", expected_action="login"))
