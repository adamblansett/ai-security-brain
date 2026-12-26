"""Security middleware, RBAC auth tokens, Separation of Duties, and authenticated vault."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from fastapi import Depends, HTTPException, Request, status

from app.core.config import Settings, get_settings

VALID_ROLES = frozenset({"viewer", "analyst", "sec_approver", "msp_admin", "platform_admin"})


@dataclass(frozen=True)
class ActorContext:
    actor_id: str
    role: str
    tenant_id: str | None = None
    from_bearer_token: bool = False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    padding = "=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode(raw + padding)


def issue_token(
    actor_id: str,
    role: str,
    secret_key: str,
    tenant_id: str | None = None,
    ttl_seconds: int = 3600,
) -> str:
    """Issue a compact HMAC-SHA256 signed bearer token."""
    if role not in VALID_ROLES:
        raise ValueError(f"Invalid role: {role}")
    payload: dict[str, Any] = {
        "sub": actor_id,
        "role": role,
        "tid": tenant_id,
        "exp": int(time.time()) + ttl_seconds,
    }
    header_b64 = _b64url_encode(b'{"alg":"HS256","typ":"JWT"}')
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def verify_token(token: str, secret_key: str) -> ActorContext:
    """Verify HMAC-SHA256 bearer token signature and expiry."""
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed token")
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        actual = _b64url_decode(sig_b64)
        if not hmac.compare_digest(actual, expected):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token payload"
        ) from exc

    if int(payload.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")

    role = str(payload.get("role", ""))
    sub = str(payload.get("sub", ""))
    if not sub or role not in VALID_ROLES:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid claims")
    return ActorContext(
        actor_id=sub,
        role=role,
        tenant_id=payload.get("tid"),
        from_bearer_token=True,
    )


def get_current_actor(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> ActorContext:
    """Resolve authenticated actor; permits explicit local dev fallback only when disabled."""
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        return verify_token(token, settings.auth_secret_key)

    if settings.auth_require_token or settings.app_env == "production":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token required",
        )

    dev_role = request.headers.get("x-dev-role", "platform_admin")
    if dev_role not in VALID_ROLES:
        dev_role = "viewer"
    dev_actor = request.headers.get("x-dev-actor", "local-operator")
    dev_tenant = request.headers.get("x-tenant-id")
    return ActorContext(
        actor_id=dev_actor,
        role=dev_role,
        tenant_id=dev_tenant,
        from_bearer_token=False,
    )


def require_roles(*allowed_roles: str) -> Callable[..., ActorContext]:
    """Dependency enforcing role membership."""
    allowed = frozenset(allowed_roles)

    def _checker(actor: ActorContext = Depends(get_current_actor)) -> ActorContext:
        if actor.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{actor.role}' lacks permission; required: {sorted(allowed)}",
            )
        return actor

    return _checker


_CROSS_TENANT_ROLES = frozenset({"msp_admin", "platform_admin"})


def authorize_tenant_access(actor: ActorContext, tenant_id: str) -> None:
    """Authorize that an actor is permitted to access the requested tenant before binding RLS."""
    if actor.tenant_id and actor.tenant_id != "*":
        if actor.tenant_id != tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Actor '{actor.actor_id}' is scoped to tenant '{actor.tenant_id}' "
                    f"and cannot access tenant '{tenant_id}'."
                ),
            )
        return

    if actor.from_bearer_token and actor.role not in _CROSS_TENANT_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Role '{actor.role}' requires a tenant-scoped bearer token matching "
                f"tenant '{tenant_id}'."
            ),
        )


def check_separation_of_duties(requested_by: str, decided_by: str, enforce: bool) -> None:
    """Block self-approval when Separation of Duties is enabled."""
    if enforce and requested_by and requested_by.strip().lower() == decided_by.strip().lower():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Separation of Duties violation: the requester cannot approve "
                "their own remediation action."
            ),
        )


def _derive_vault_keys(master_key: str, salt: bytes) -> tuple[bytes, bytes]:
    material = hashlib.pbkdf2_hmac("sha256", master_key.encode("utf-8"), salt, 100_000, dklen=64)
    return material[:32], material[32:]


def _xor_ctr_stream(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    out = bytearray(len(data))
    block_idx = 0
    offset = 0
    while offset < len(data):
        counter = block_idx.to_bytes(8, "big")
        keystream = hashlib.sha256(enc_key + nonce + counter).digest()
        chunk_len = min(len(keystream), len(data) - offset)
        for i in range(chunk_len):
            out[offset + i] = data[offset + i] ^ keystream[i]
        offset += chunk_len
        block_idx += 1
    return bytes(out)


def encrypt_secret(plaintext: str, master_key: str) -> str:
    """Pure-stdlib Encrypt-then-MAC authenticated encryption (PBKDF2 + SHA256-CTR + HMAC)."""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = _derive_vault_keys(master_key, salt)
    ciphertext = _xor_ctr_stream(plaintext.encode("utf-8"), enc_key, nonce)
    tag = hmac.new(mac_key, b"v1" + salt + nonce + ciphertext, hashlib.sha256).digest()
    return "v1." + ".".join(
        (
            _b64url_encode(salt),
            _b64url_encode(nonce),
            _b64url_encode(ciphertext),
            _b64url_encode(tag),
        )
    )


def decrypt_secret(envelope: str, master_key: str) -> str:
    """Decrypt and authenticate an envelope produced by encrypt_secret()."""
    parts = envelope.split(".")
    if len(parts) != 5 or parts[0] != "v1":
        raise ValueError("Invalid secret envelope format")
    salt = _b64url_decode(parts[1])
    nonce = _b64url_decode(parts[2])
    ciphertext = _b64url_decode(parts[3])
    tag = _b64url_decode(parts[4])
    enc_key, mac_key = _derive_vault_keys(master_key, salt)
    expected = hmac.new(mac_key, b"v1" + salt + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Secret envelope authentication failed")
    return _xor_ctr_stream(ciphertext, enc_key, nonce).decode("utf-8")


class SecurityHeadersMiddleware:
    """Pure ASGI middleware applying hardened HTTP security headers."""

    _HEADERS = [
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"referrer-policy", b"strict-origin-when-cross-origin"),
        (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
        (b"content-security-policy", b"default-src 'self'; frame-ancestors 'none'"),
    ]

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def _send_wrapper(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing = {k.lower() for k, _ in headers}
                for key, value in self._HEADERS:
                    if key not in existing:
                        headers.append((key, value))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, _send_wrapper)


class RateLimitMiddleware:
    """In-memory sliding-window rate limiter keyed by client IP."""

    def __init__(self, app: Any, requests_per_minute: int = 180) -> None:
        self.app = app
        self.limit = max(1, requests_per_minute)
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        client_ip = client[0] if client else "unknown"
        now = time.monotonic()
        window = self._hits[client_ip]
        while window and now - window[0] > 60.0:
            window.popleft()
        if len(window) >= self.limit:
            body = b'{"detail":"Rate limit exceeded"}'
            await send(
                {
                    "type": "http.response.start",
                    "status": 429,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"retry-after", b"60"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        window.append(now)
        await self.app(scope, receive, send)
