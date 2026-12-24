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
from common.exception.app_exception import AppAuthenticationFailed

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



# JSB 影子聊天用户无 ChatUser 表行，使用独立缓存键保存服务端会话，避免污染 ChatUser 会话缓存。
JSB_SESSION_CACHE_VERSION = "JSB_CHAT_SESSION"


def jsb_session_cache_key(token):
    return f"jsb-chat:{token}"


def build_jsb_profile(claims):
    """从已验签断言提取展示资料（无 ChatUser 表行的轻量身份档案）。"""
    username = str(claims.get("username") or "").strip() or f"jsb_{claims.get('sub')}"
    nickname = str(claims.get("nickname") or "").strip() or username
    job_no = str(claims.get("jobNo") or "").strip()
    # 对话日志用户列与搜索统一读 asker.username：展示为「汉语姓名(工号)」，如 王旭博(WangXubo)
    display_label = f"{nickname}({job_no})" if job_no and job_no != nickname else nickname
    return {
        "username": display_label,
        "nick_name": nickname,
        "nickName": nickname,
        "job_no": job_no,
        "source": JSB_LOGIN_TYPE,
    }


def create_jsb_session(token, chat_user_id, application_id, timeout, profile=None):
    from django.core.cache import cache
    cache.set(jsb_session_cache_key(token), {
        "chat_user_id": str(chat_user_id),
        "application_id": str(application_id),
        "profile": profile or {},
    }, timeout=timeout, version=JSB_SESSION_CACHE_VERSION)


def get_jsb_session_profile(token):
    """读取 JSB 会话缓存中的展示资料（返回轻量对象供 Profile 序列化器使用）。"""
    from types import SimpleNamespace
    from django.core.cache import cache
    session = cache.get(jsb_session_cache_key(token), version=JSB_SESSION_CACHE_VERSION) or {}
    info = session.get("profile") or {}
    username = info.get("username") or f"user_{session.get('chat_user_id', '')[:8]}"
    nick_name = info.get("nick_name") or username
    job_no = info.get("job_no") or ""
    return SimpleNamespace(
        id=str(session.get("chat_user_id") or ""),
        username=username,
        nick_name=nick_name,
        job_no=job_no,
        email="",
        language=None,
        source=JSB_LOGIN_TYPE,
        password="",
    )


def validate_and_touch_jsb_session(token, chat_user_id, timeout):
    from django.core.cache import cache
    key = jsb_session_cache_key(token)
    session = cache.get(key, version=JSB_SESSION_CACHE_VERSION)
    if not session or str(session.get("chat_user_id")) != str(chat_user_id):
        raise AppAuthenticationFailed(1002, "Login expired")
    cache.touch(key, timeout=timeout, version=JSB_SESSION_CACHE_VERSION)


def delete_jsb_session(token):
    from django.core.cache import cache
    cache.delete(jsb_session_cache_key(token), version=JSB_SESSION_CACHE_VERSION)
