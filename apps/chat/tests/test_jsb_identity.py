# coding=utf-8
import base64
import hashlib
import hmac
import json
import time

from django.core import signing
from django.test import SimpleTestCase
from unittest.mock import patch

from chat.serializers.chat_authentication import JsbAuthenticationSerializer
from chat.serializers.chat_embed_serializers import ChatEmbedSerializer
from common.auth.jsb_identity import (
    JSB_CHAT_NAMESPACE,
    JsbIdentityError,
    derive_jsb_chat_user_id,
    verify_jsb_identity_token,
)
from common.exception.app_exception import AppApiException
from maxkb.const import CONFIG


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")


def _make_token(payload, secret="test-jsb-secret", header=None):
    header = header or {"alg": "HS256", "typ": "JWT"}
    encoded_header = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    encoded_payload = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{encoded_header}.{encoded_payload}"
    signature = hmac.new(secret.encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url(signature)}"


def _claims(**overrides):
    now = int(time.time())
    claims = {
        "iss": "jsb",
        "aud": "maxkb",
        "sub": "1",
        "userType": "admin",
        "iat": now,
        "exp": now + 300,
        "jti": "test-jti",
    }
    claims.update(overrides)
    return claims


class JsbIdentityTokenTest(SimpleTestCase):
    def setUp(self):
        self._original = {
            "JSB_IDENTITY_SECRET": CONFIG.get("JSB_IDENTITY_SECRET"),
            "JSB_IDENTITY_ISSUER": CONFIG.get("JSB_IDENTITY_ISSUER"),
            "JSB_IDENTITY_AUDIENCE": CONFIG.get("JSB_IDENTITY_AUDIENCE"),
        }
        CONFIG["JSB_IDENTITY_SECRET"] = "test-jsb-secret"
        CONFIG["JSB_IDENTITY_ISSUER"] = "jsb"
        CONFIG["JSB_IDENTITY_AUDIENCE"] = "maxkb"

    def tearDown(self):
        for key, value in self._original.items():
            if value is None:
                CONFIG.pop(key, None)
            else:
                CONFIG[key] = value

    def test_verify_and_derive_stable_chat_user_id(self):
        payload = _claims()
        token = _make_token(payload)

        claims = verify_jsb_identity_token(token)

        self.assertEqual("1", claims["sub"])
        first = derive_jsb_chat_user_id(claims)
        second = derive_jsb_chat_user_id(claims)
        self.assertEqual(first, second)
        self.assertEqual(
            first,
            __import__("uuid").uuid5(JSB_CHAT_NAMESPACE, "jsb:admin:1").__str__(),
        )
        other = derive_jsb_chat_user_id(_claims(sub="2"))
        self.assertNotEqual(first, other)

    def test_rejects_invalid_tokens(self):
        now = int(time.time())
        cases = [
            ("expired", _make_token(_claims(exp=now - 1)), "test-jsb-secret"),
            ("wrong-secret", _make_token(_claims(), secret="other-secret"), "test-jsb-secret"),
            ("wrong-audience", _make_token(_claims(aud="other")), "test-jsb-secret"),
            ("wrong-issuer", _make_token(_claims(iss="other")), "test-jsb-secret"),
            ("wrong-alg", _make_token(_claims(), header={"alg": "none", "typ": "JWT"}), "test-jsb-secret"),
            ("empty-sub", _make_token(_claims(sub="")), "test-jsb-secret"),
            ("missing-secret", _make_token(_claims()), ""),
            ("malformed", "not-a-jwt", "test-jsb-secret"),
        ]
        for name, token, secret in cases:
            with self.subTest(name=name):
                CONFIG["JSB_IDENTITY_SECRET"] = secret
                with self.assertRaises(JsbIdentityError):
                    verify_jsb_identity_token(token)

    def test_serializer_ignores_client_identity_and_issues_stable_token(self):
        token = _make_token(_claims())
        fake_app_token = type("AppToken", (), {"application_id": "application-1"})()
        with (
            patch("chat.serializers.chat_authentication.QuerySet") as query_set,
            patch("common.auth.common.get_key", return_value="test-signing-key"),
        ):
            query_set.return_value.filter.return_value.first.return_value = fake_app_token
            issued = JsbAuthenticationSerializer(
                data={
                    "access_token": "application-access-token",
                    "identity_token": token,
                    "userId": 999,
                    "sub": "999",
                }
            ).auth()
            issued_again = JsbAuthenticationSerializer(
                data={"access_token": "application-access-token", "identity_token": token}
            ).auth()

        details = signing.loads(issued, key="test-signing-key")
        details_again = signing.loads(issued_again, key="test-signing-key")
        self.assertEqual("CHAT_USER", details["type"])
        self.assertEqual("JSB", details["login_type"])
        self.assertEqual(details["id"], details_again["id"])
        self.assertEqual(
            details["id"], derive_jsb_chat_user_id(_claims())
        )
        self.assertEqual("application-1", details["kwargs"]["application_id"])
        self.assertNotEqual("999", details["id"])

    def test_serializer_rejects_invalid_identity_or_application(self):
        with (
            patch("chat.serializers.chat_authentication.QuerySet") as query_set,
            patch("common.auth.common.get_key", return_value="test-signing-key"),
        ):
            query_set.return_value.filter.return_value.first.return_value = type(
                "AppToken", (), {"application_id": "application-1"}
            )()
            with self.assertRaises(AppApiException) as ctx:
                JsbAuthenticationSerializer(
                    data={"access_token": "application-access-token", "identity_token": "bad"}
                ).auth()
            self.assertEqual(401, ctx.exception.code)

            query_set.return_value.filter.return_value.first.return_value = None
            with self.assertRaises(AppApiException) as ctx:
                JsbAuthenticationSerializer(
                    data={"access_token": "invalid", "identity_token": _make_token(_claims())}
                ).auth()
            self.assertEqual(500, ctx.exception.code)

    def test_embed_query_passes_chat_identity(self):
        class FakeApp:
            work_flow = {
                "nodes": [
                    {
                        "id": "base-node",
                        "properties": {
                            "api_input_field_list": [
                                {"variable": "jt_mcp_session", "assignment_method": "api_input"}
                            ]
                        },
                    }
                ]
            }

        query = ChatEmbedSerializer.get_query_api_input(
            FakeApp(),
            {"jt_mcp_session": "session-token", "jt_chat_identity": "a+b.c"},
        )
        self.assertIn("jt_mcp_session=session-token", query)
        self.assertIn("jt_chat_identity=a%2Bb.c", query)
