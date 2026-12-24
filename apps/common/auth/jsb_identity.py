# coding=utf-8
"""
JSB 聊天身份断言验签与稳定 chat_user_id 计算。

JSB 使用 HS256 签发短时断言（iss=jsb、aud=maxkb、sub=JSB 用户编号、userType=admin）。
MaxKB 只信任服务端验签后的 sub，并按固定命名空间生成稳定的聊天用户 ID，用于会话历史归属。
"""

import base64
import hashlib
import hmac
import json
import re
import time
import uuid

from maxkb.const import CONFIG

JSB_LOGIN_TYPE = "JSB"
JSB_CHAT_NAMESPACE = uuid.UUID("2f6c4d7e-8a91-4b3c-9d2e-5a7f1c8b3e64")
_SUBJECT_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ISSUER_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


class JsbIdentityError(ValueError):
    """JSB 身份断言无效（不向调用方暴露具体校验细节）。"""


def _b64url_decode(segment):
    if not isinstance(segment, str) or not segment:
        raise JsbIdentityError("invalid segment")
    padding = "=" * ((4 - len(segment) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(segment + padding)
    except Exception as ex:
        raise JsbIdentityError("invalid base64url") from ex


def _decode_json(segment):
    try:
        value = json.loads(_b64url_decode(segment).decode("utf-8"))
    except JsbIdentityError:
        raise
    except Exception as ex:
        raise JsbIdentityError("invalid json") from ex
    if not isinstance(value, dict):
        raise JsbIdentityError("json must be object")
    return value


def verify_jsb_identity_token(token):
    """校验 JSB 身份断言并返回 claims；失败统一抛 JsbIdentityError。"""
    secret = str(CONFIG.get("JSB_IDENTITY_SECRET") or "").strip()
    if not secret:
        raise JsbIdentityError("jsb identity secret is not configured")
    if not isinstance(token, str) or not token.strip():
        raise JsbIdentityError("empty token")
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise JsbIdentityError("invalid token format")

    header = _decode_json(parts[0])
    if header.get("alg") != "HS256" or header.get("typ") not in (None, "JWT"):
        raise JsbIdentityError("unsupported token algorithm")

    signing_input = f"{parts[0]}.{parts[1]}".encode("utf-8")
    expected_signature = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    actual_signature = _b64url_decode(parts[2])
    if not hmac.compare_digest(expected_signature, actual_signature):
        raise JsbIdentityError("invalid signature")

    claims = _decode_json(parts[1])
    now = int(time.time())
    issuer = str(CONFIG.get("JSB_IDENTITY_ISSUER") or "jsb").strip()
    audience = str(CONFIG.get("JSB_IDENTITY_AUDIENCE") or "maxkb").strip()
    if claims.get("iss") != issuer:
        raise JsbIdentityError("invalid issuer")
    token_audience = claims.get("aud")
    audience_matched = (
        audience in token_audience
        if isinstance(token_audience, list)
        else token_audience == audience
    )
    if not audience_matched:
        raise JsbIdentityError("invalid audience")
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or int(exp) <= now:
        raise JsbIdentityError("token expired")
    iat = claims.get("iat")
    if iat is not None and (
        not isinstance(iat, (int, float)) or int(iat) > now + 300 or int(iat) > int(exp)
    ):
        raise JsbIdentityError("invalid issued-at")
    subject = claims.get("sub")
    if not isinstance(subject, str) or not _SUBJECT_PATTERN.match(subject):
        raise JsbIdentityError("invalid subject")
    user_type = claims.get("userType", "admin")
    if not isinstance(user_type, str) or not _ISSUER_PATTERN.match(user_type):
        raise JsbIdentityError("invalid user type")
    return claims


def derive_jsb_chat_user_id(claims):
    """由已验签 claims 计算稳定的 MaxKB chat_user_id（同一 JSB 用户跨浏览器一致）。"""
    subject = str(claims.get("sub") or "").strip()
    user_type = str(claims.get("userType") or "admin").strip()
    if not subject or not user_type:
        raise JsbIdentityError("missing subject")
    return str(uuid.uuid5(JSB_CHAT_NAMESPACE, f"jsb:{user_type}:{subject}"))
