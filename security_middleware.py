"""Middleware безопасности: HTTP-заголовки и ограничение частоты запросов."""
import os
import time
from collections import defaultdict, deque

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "font-src 'self' https://cdn.jsdelivr.net; "
            "img-src 'self' data: blob:; "
            "frame-ancestors 'none';"
        )
        if os.getenv("SD_HTTPS", "0") == "1":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Ограничение частоты POST-запросов на вход и создание заявок."""

    LIMITS = {
        "/login": (15, 60),
        "/db-admin/login": (6, 300),
        "/tickets/new": (20, 60),
    }

    def __init__(self, app):
        super().__init__(app)
        self._hits = defaultdict(deque)

    async def dispatch(self, request: Request, call_next):
        if request.method == "POST" and request.url.path in self.LIMITS:
            max_req, window = self.LIMITS[request.url.path]
            ip = request.client.host if request.client else "unknown"
            key = f"{ip}:{request.url.path}"
            now = time.monotonic()
            q = self._hits[key]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= max_req:
                return JSONResponse(
                    {"detail": "Слишком много запросов. Попробуйте позже."},
                    status_code=429,
                )
            q.append(now)
        return await call_next(request)
