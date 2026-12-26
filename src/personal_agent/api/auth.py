"""本地网关双模认证与 CSRF 防护：Bearer Token + HttpOnly SameSite=Strict 会话 Cookie。"""

from __future__ import annotations

import hmac
import secrets
from dataclasses import dataclass
from urllib.parse import urlparse

from fastapi import HTTPException, Request, Response, status

SESSION_COOKIE_NAME = "pa_session"
CSRF_COOKIE_NAME = "pa_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"


@dataclass(frozen=True, slots=True)
class AuthIdentity:
    mode: str  # "bearer" | "cookie"
    session_id: str | None = None
    csrf_token: str | None = None


def _normalize_origin(raw_url: str) -> str | None:
    parsed = urlparse(raw_url.strip())
    if not parsed.scheme or not parsed.netloc:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def _request_origin(request: Request) -> str:
    scheme = request.url.scheme.lower()
    host = request.headers.get("host") or request.url.netloc
    return f"{scheme}://{host.lower()}"


def _verify_same_origin(request: Request) -> None:
    """若请求携带 Origin 或 Referer，则强制校验其与当前服务同源以阻断跨站请求。"""
    expected = _request_origin(request)
    origin_hdr = request.headers.get("origin")
    if origin_hdr is not None:
        if origin_hdr.strip().lower() == "null":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-origin request rejected (null Origin)",
            )
        actual = _normalize_origin(origin_hdr)
        if actual != expected:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-origin request rejected (Origin mismatch)",
            )
        return

    referer_hdr = request.headers.get("referer")
    if referer_hdr is not None:
        actual = _normalize_origin(referer_hdr)
        if actual != expected:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-origin request rejected (Referer mismatch)",
            )


class AuthManager:
    """管理本地 Bearer Token 校验与浏览器会话 Cookie / Double-Submit CSRF。"""

    def __init__(self, bearer_token: str, *, cookie_secure: bool = False) -> None:
        self._bearer_token = bearer_token
        self._cookie_secure = cookie_secure
        # session_id -> csrf_token
        self._sessions: dict[str, str] = {}

    def verify_bearer_value(self, token: str) -> bool:
        if not self._bearer_token or not token:
            return False
        return hmac.compare_digest(token, self._bearer_token)

    def _extract_bearer(self, request: Request) -> str | None:
        auth_header = request.headers.get("authorization")
        if not auth_header:
            return None
        scheme, _, creds = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not creds.strip():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Authorization header format",
            )
        return creds.strip()

    def create_session(self, response: Response) -> tuple[str, str]:
        session_id = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        self._sessions[session_id] = csrf_token
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=session_id,
            httponly=True,
            samesite="strict",
            secure=self._cookie_secure,
            path="/",
        )
        response.set_cookie(
            key=CSRF_COOKIE_NAME,
            value=csrf_token,
            httponly=False,
            samesite="strict",
            secure=self._cookie_secure,
            path="/",
        )
        return (session_id, csrf_token)

    def revoke_session(self, session_id: str | None, response: Response) -> None:
        if session_id is not None:
            self._sessions.pop(session_id, None)
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        response.delete_cookie(key=CSRF_COOKIE_NAME, path="/")

    def inspect_request(self, request: Request) -> AuthIdentity | None:
        """非抛错检查当前请求身份（用于 GET /api/auth/session 状态探测）。"""
        auth_header = request.headers.get("authorization")
        if auth_header:
            scheme, _, creds = auth_header.partition(" ")
            if scheme.lower() == "bearer" and self.verify_bearer_value(creds.strip()):
                return AuthIdentity(mode="bearer")
            return None

        sid = request.cookies.get(SESSION_COOKIE_NAME)
        if sid and sid in self._sessions:
            return AuthIdentity(mode="cookie", session_id=sid, csrf_token=self._sessions[sid])
        return None

    def authenticate_login(self, request: Request, provided_token: str | None) -> None:
        """校验登录请求：同源校验 + Bearer/Body Token 常量时间比对。"""
        _verify_same_origin(request)
        bearer = self._extract_bearer(request)
        candidate = provided_token if provided_token is not None else bearer
        if not candidate or not self.verify_bearer_value(candidate):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API bearer token",
            )

    def require_read_auth(self, request: Request) -> AuthIdentity:
        """只读与 SSE 接口鉴权：支持 Authorization: Bearer 或 HttpOnly 会话 Cookie。"""
        bearer = self._extract_bearer(request)
        if bearer is not None:
            if not self.verify_bearer_value(bearer):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid bearer token",
                )
            return AuthIdentity(mode="bearer")

        sid = request.cookies.get(SESSION_COOKIE_NAME)
        if sid and sid in self._sessions:
            return AuthIdentity(mode="cookie", session_id=sid, csrf_token=self._sessions[sid])

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )

    def require_write_auth(self, request: Request) -> AuthIdentity:
        """写接口与审批回调鉴权：强制同源校验 + Bearer Token 或 Cookie+Double-Submit CSRF。"""
        _verify_same_origin(request)

        bearer = self._extract_bearer(request)
        if bearer is not None:
            if not self.verify_bearer_value(bearer):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid bearer token",
                )
            return AuthIdentity(mode="bearer")

        sid = request.cookies.get(SESSION_COOKIE_NAME)
        if not sid or sid not in self._sessions:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
            )

        expected_csrf = self._sessions[sid]
        cookie_csrf = request.cookies.get(CSRF_COOKIE_NAME, "")
        header_csrf = request.headers.get(CSRF_HEADER_NAME, "")
        if (
            not cookie_csrf
            or not header_csrf
            or not hmac.compare_digest(cookie_csrf, expected_csrf)
            or not hmac.compare_digest(header_csrf, expected_csrf)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Missing or invalid CSRF token",
            )
        return AuthIdentity(mode="cookie", session_id=sid, csrf_token=expected_csrf)
