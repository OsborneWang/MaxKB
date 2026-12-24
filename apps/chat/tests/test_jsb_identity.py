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
        fake_app_token = type("AppToken", (), {"application_id": "application-1", "authentication": False})()
        with (
            patch("chat.serializers.chat_authentication.QuerySet") as query_set,
            patch("common.auth.common.get_key", return_value="test-signing-key"),
            patch("django.core.cache.cache") as fake_cache,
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
                "AppToken", (), {"application_id": "application-1", "authentication": False}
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
            self.assertEqual(401, ctx.exception.code)

            # authentication=True 的应用禁止免密桥接，返回 403
            query_set.return_value.filter.return_value.first.return_value = type(
                "AppToken", (), {"application_id": "application-1", "authentication": True}
            )()
            with self.assertRaises(AppApiException) as ctx:
                JsbAuthenticationSerializer(
                    data={"access_token": "login-only-app", "identity_token": _make_token(_claims())}
                ).auth()
            self.assertEqual(403, ctx.exception.code)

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
        self.assertNotIn("jt_chat_identity", query)
        self.assertNotIn("session-token", ChatEmbedSerializer.get_query_api_input(FakeApp(), {"jt_mcp_session": "secret-mcp-token"}))

    def test_jsb_token_requires_server_session_and_expires(self):
        """login_type=JSB 的 Token 必须有服务端缓存会话，且签名年龄超过 SESSION_TIMEOUT 即失效。"""
        from django.core import signing
        from common.auth import jsb_identity
        from common.auth.handle.impl.chat_user_token import ChatUserToken
        from common.auth.common import ChatToken, parse_token
        from common.constants.authentication_type import AuthenticationType

        now = int(time.time())
        with (
            patch("common.auth.common.get_key", return_value="test-signing-key"),
            patch("common.auth.jsb_identity.CONFIG") as mock_cfg,
            patch("django.core.cache.cache") as fake_cache,
        ):
            mock_cfg.get_session_timeout.return_value = 28800
            token = ChatToken("46cf-uuid", AuthenticationType.CHAT_USER, "JSB", application_id="app-1").to_token()
            jsb_identity.create_jsb_session(token, "46cf-uuid", "app-1", 28800)
            fake_cache.get.return_value = {"chat_user_id": "46cf-uuid", "application_id": "app-1"}
            jsb_identity.validate_and_touch_jsb_session(token, "46cf-uuid", 28800)
            fake_cache.touch.assert_called()

            # 登出删除缓存后，缓存返回 None -> 抛 AppAuthenticationFailed
            fake_cache.get.return_value = None
            with self.assertRaises(Exception):
                jsb_identity.validate_and_touch_jsb_session(token, "46cf-uuid", 28800)

        # 签名超龄：直接篡改时间戳不可行（签名保护），用 mock time 使 signing.loads 检查 max_age 过期
        raw_old = signing.dumps(
            {"id": "46cf-uuid", "type": "CHAT_USER", "login_type": "JSB"},
            key="test-signing-key",
        )
        from django.core.signing import TimestampSigner
        signer = TimestampSigner(key="test-signing-key")
        with patch("time.time", return_value=now - 40000):
            old_signed = signer.sign_object({"id": "x", "type": "CHAT_USER", "login_type": "JSB"})
        with patch("common.auth.common.get_key", return_value="test-signing-key"):
            with self.assertRaises(Exception):
                parse_token(old_signed)

    def test_sensitive_snapshot_masks_mcp_session(self):
        from common.utils.sensitive_mask import sanitize_workflow_snapshot
        ctx = {"global": {"jt_mcp_session": "REAL_SECRET_TOKEN_123", "other": "keep"}}
        details = [{"global_fields": [{"key": "jt_mcp_session", "value": "REAL_SECRET_TOKEN_123"}]}]
        safe_ctx, safe_details = sanitize_workflow_snapshot(ctx, details)
        self.assertEqual("******", safe_ctx["global"]["jt_mcp_session"])
        self.assertEqual("******", safe_details[0]["global_fields"][0]["value"])
        self.assertEqual("keep", safe_ctx["global"]["other"])
        # 原内存对象不被修改（运行期仍需真实 Token 调用 MCP）
        self.assertEqual("REAL_SECRET_TOKEN_123", ctx["global"]["jt_mcp_session"])

class JsbProfileBridgeTest(SimpleTestCase):
    def test_profile_from_session_and_asker_serializer(self):
        from django.core.cache import cache
        from common.auth.jsb_identity import (
            JSB_SESSION_CACHE_VERSION,
            build_jsb_profile,
            create_jsb_session,
            delete_jsb_session,
            get_jsb_session_profile,
        )
        from system_manage.serializers.chat_user import ChatUserProfileSerializer

        token = "unit-jsb-session-token"
        profile = build_jsb_profile({"sub": "1", "username": "admin", "nickname": "管理员"})
        store = {}
        with patch("django.core.cache.cache.set", side_effect=lambda k, v, **kw: store.__setitem__(k, v)), \
             patch("django.core.cache.cache.get", side_effect=lambda k, **kw: store.get(k)), \
             patch("django.core.cache.cache.delete", side_effect=lambda k, **kw: store.pop(k, None)):
            create_jsb_session(token, "46cf4b29-f58f-514e-bf06-b5bf6d126a45", "app-1", 3600, profile=profile)
            cached_profile = get_jsb_session_profile(token)
            data = ChatUserProfileSerializer().profile(cached_profile, source="JSB")
            self.assertEqual("admin", data["username"])
            self.assertEqual("管理员", data["nick_name"])
            self.assertEqual("JSB", data["source"])
            self.assertFalse(data["is_edit_password"])
            delete_jsb_session(token)
            fallback = get_jsb_session_profile(token)
            self.assertIsNotNone(fallback)

