from unittest import mock

import requests
from django.test import TestCase, override_settings
from rest_framework.exceptions import ValidationError

from accounts.turnstile import verify_turnstile, SITEVERIFY_URL


@override_settings(TURNSTILE_SECRET="test-secret", TURNSTILE_ALLOWED_HOSTNAMES=["bitfuse.mw", "www.bitfuse.mw"])
class TurnstileVerificationTests(TestCase):
    @mock.patch("accounts.turnstile.requests.post")
    def test_accepts_successful_token_with_expected_action_and_hostname(self, post):
        response = mock.MagicMock()
        response.json.return_value = {"success": True, "action": "login", "hostname": "bitfuse.mw"}
        response.raise_for_status.return_value = None
        post.return_value = response

        self.assertTrue(verify_turnstile("fresh-token", "login", "203.0.113.10"))
        post.assert_called_once_with(
            SITEVERIFY_URL,
            data={"secret": "test-secret", "response": "fresh-token", "remoteip": "203.0.113.10"},
            timeout=(3.0, 5.0),
        )

    def test_rejects_missing_token(self):
        with self.assertRaises(ValidationError):
            verify_turnstile("", "login")

    @mock.patch("accounts.turnstile.requests.post")
    def test_rejects_invalid_or_replayed_token(self, post):
        response = mock.MagicMock()
        response.json.return_value = {"success": False, "error-codes": ["invalid-input-response"]}
        response.raise_for_status.return_value = None
        post.return_value = response

        with self.assertRaises(ValidationError):
            verify_turnstile("used-token", "login")

    @mock.patch("accounts.turnstile.requests.post")
    def test_rejects_action_mismatch(self, post):
        response = mock.MagicMock()
        response.json.return_value = {"success": True, "action": "register", "hostname": "bitfuse.mw"}
        response.raise_for_status.return_value = None
        post.return_value = response

        with self.assertRaises(ValidationError):
            verify_turnstile("token", "login")

    @mock.patch("accounts.turnstile.requests.post")
    def test_rejects_hostname_mismatch(self, post):
        response = mock.MagicMock()
        response.json.return_value = {"success": True, "action": "login", "hostname": "evil.example"}
        response.raise_for_status.return_value = None
        post.return_value = response

        with self.assertRaises(ValidationError):
            verify_turnstile("token", "login")

    @mock.patch("accounts.turnstile.requests.post", side_effect=requests.Timeout("timeout"))
    def test_fails_closed_when_siteverify_is_unavailable(self, post):
        with self.assertRaises(ValidationError):
            verify_turnstile("token", "login")

    @override_settings(TURNSTILE_SECRET="", TURNSTILE_ALLOWED_HOSTNAMES=["bitfuse.mw"])
    def test_fails_closed_when_secret_is_not_configured(self):
        with self.assertRaises(ValidationError):
            verify_turnstile("token", "login")
