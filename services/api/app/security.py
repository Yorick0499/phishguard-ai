"""Authentication (scrypt passwords, HMAC-SHA256 JWT, SHA-256 API keys) and rate limiting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import defaultdict, deque
from datetime import UTC, datetime
from typing import Any

from fastapi import Depends, HTTPException, Request, status
from services.api.app.config import get_settings
from services.api.app.database import get_db
from services.api.app.models import ApiKey, User
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt_b64, dk_b64 = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


def create_access_token(user_id: str, email: str) -> str:
    settings = get_settings()
    now = int(time.time())
    header = _b64url_encode(
        json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode()
    )
    payload = _b64url_encode(
        json.dumps(
            {
                "sub": user_id,
                "email": email,
                "iat": now,
                "exp": now + settings.jwt_access_token_expire_minutes * 60,
            },
            separators=(",", ":"),
        ).encode()
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(settings.jwt_secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> dict[str, object] | None:
    settings = get_settings()
    parts = token.split(".")
    if len(parts) != 3:
        return None
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    expected_sig = hmac.new(
        settings.jwt_secret_key.encode("utf-8"), signing_input, hashlib.sha256
    ).digest()
    try:
        actual_sig = _b64url_decode(parts[2])
        if not hmac.compare_digest(actual_sig, expected_sig):
            return None
        payload: dict[str, Any] = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        exp = int(payload.get("exp", 0))
        if exp < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def generate_api_key() -> tuple[str, str, str]:
    """Return (plaintext_key, key_prefix, sha256_peppered_hash). Plaintext is shown once."""
    settings = get_settings()
    raw = f"pg_live_{secrets.token_urlsafe(32)}"
    prefix = raw[:14]
    key_hash = hash_api_key(raw, settings.api_key_pepper)
    return raw, prefix, key_hash


def hash_api_key(raw_key: str, pepper: str | None = None) -> str:
    pep = pepper if pepper is not None else get_settings().api_key_pepper
    return hashlib.sha256(f"{pep}:{raw_key}".encode()).hexdigest()


async def get_optional_user(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> User | None:
    """Authenticate via Bearer JWT or X-API-Key header; returns None for anonymous scans."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        payload = decode_access_token(token)
        if payload and "sub" in payload:
            res = await db.execute(
                select(User).where(User.id == str(payload["sub"]), User.is_active.is_(True))
            )
            return res.scalar_one_or_none()

    api_key = request.headers.get("X-API-Key", "").strip()
    if api_key:
        k_hash = hash_api_key(api_key)
        res_ak = await db.execute(
            select(ApiKey).where(ApiKey.key_hash == k_hash, ApiKey.revoked_at.is_(None))
        )
        ak = res_ak.scalar_one_or_none()
        if ak is not None:
            ak.last_used_at = datetime.now(UTC)
            await db.commit()
            u_res = await db.execute(
                select(User).where(User.id == ak.user_id, User.is_active.is_(True))
            )
            return u_res.scalar_one_or_none()
    return None


async def require_user(user: User | None = Depends(get_optional_user)) -> User:
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required"
        )
    return user


class SlidingWindowRateLimiter:
    """Redis-backed rate limiter with automatic in-memory fallback."""

    def __init__(self) -> None:
        self._local: dict[str, deque[float]] = defaultdict(deque)
        self._redis_client: Any = None

    async def check(self, key: str, limit_per_minute: int) -> None:
        now = time.time()
        window_start = now - 60.0

        # Try Redis if available, else local sliding window
        try:
            import redis.asyncio as aioredis

            if self._redis_client is None:
                self._redis_client = aioredis.from_url(
                    get_settings().redis_url,
                    socket_connect_timeout=0.3,
                    socket_timeout=0.3,
                )
            r = self._redis_client
            rkey = f"pg:rl:{key}"
            pipe = r.pipeline()
            pipe.zremrangebyscore(rkey, 0, window_start)
            pipe.zadd(rkey, {f"{now}:{secrets.token_hex(4)}": now})
            pipe.zcard(rkey)
            pipe.expire(rkey, 65)
            _, _, count, _ = await pipe.execute()
            if int(count) > limit_per_minute:
                raise HTTPException(
                    status_code=429, detail="Rate limit exceeded. Try again in a minute."
                )
            return
        except HTTPException:
            raise
        except Exception:
            # Clean fallback when Redis is unavailable (e.g. unit tests / local lite mode)
            dq = self._local[key]
            while dq and dq[0] < window_start:
                dq.popleft()
            if len(dq) >= limit_per_minute:
                raise HTTPException(
                    status_code=429, detail="Rate limit exceeded. Try again in a minute."
                ) from None
            dq.append(now)


rate_limiter = SlidingWindowRateLimiter()
