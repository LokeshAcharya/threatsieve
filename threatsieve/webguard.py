"""Request guard: which requests the web GUI answers, and the security headers it sends.

The GUI listens on 127.0.0.1 and has no login, so the danger is the user's own browser: any web page can make
it send requests here. Three checks, all without tokens or cookies:

1. Host (DNS rebinding): only names of this computer. A page on evil.example that re-points its name to
   127.0.0.1 is "same origin" for the browser, but it still sends "Host: evil.example".
2. Origin (cross-site requests): browsers say where a request comes from. "same-site" is refused too, because
   ports do not count for a site: any other program with a web page on 127.0.0.1 is "same-site".
3. Requests with neither Sec-Fetch-Site nor Origin are not from a browser page (curl, MISP) and pass.

Rules 2 and 3 follow Go's net/http.CrossOriginProtection and OWASP's CSRF cheat sheet. They only work if GET
never changes anything or spends lookup quota: use POST for that.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

ALLOWED_HOSTS = ["127.0.0.1", "localhost", "[::1]"]  # any port, so a forwarded port works
MAX_BODY = 2 * 1024 * 1024  # bytes per request; one pasted text field may be 1 MB (Starlette's own limit)
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; "
        "script-src 'self'; "  # no inline scripts and no on...= attributes: see static/app.js
        "style-src 'self'; "
        "style-src-attr 'unsafe-inline'; "  # style="..." attributes (bar widths, spacing), not <style>
        "img-src 'self'; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "form-action 'self'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    # Page addresses contain the indicator being investigated, so other sites get no referrer at all.
    # Not "no-referrer": that makes browsers send "Origin: null" with our own forms.
    "Referrer-Policy": "same-origin",
}


def from_other_site(headers: Headers) -> bool:
    """True if a browser says another origin caused this request (another port or host name counts)."""
    return headers.get("sec-fetch-site") in ("cross-site", "same-site")


def allowed(method: str, headers: Headers) -> bool:
    if method in SAFE_METHODS:
        # Links to our pages are fine; other sites may not load them as images, scripts, frames or fetches.
        return not from_other_site(headers) or (
            headers.get("sec-fetch-mode") == "navigate" and headers.get("sec-fetch-dest") == "document"
        )
    site = headers.get("sec-fetch-site")
    if site is not None:
        return site in ("same-origin", "none")
    origin = headers.get("origin")  # browsers from before 2023, and non-browser clients
    return origin is None or urlsplit(origin).netloc == headers.get("host")


class RequestGuard:
    """Pure ASGI middleware. The Host check is Starlette's TrustedHostMiddleware, added next to it in web.py."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in HEADERS.items():
                    headers.setdefault(name, value)
            await send(message)

        if allowed(scope["method"], Headers(scope=scope)):
            await self.app(scope, receive, send_with_headers)
        else:
            refusal = PlainTextResponse("Refused: this request came from another website.\n", status_code=403)
            await refusal(scope, receive, send_with_headers)
