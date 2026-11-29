"""Loopback-only HTTP API, stdlib only.

GET /health, GET /version, GET /roles, POST /charter/check {url}.
v0.3 hardening: ThreadingHTTPServer (one slow client cannot block the
rest), 64 KiB body cap, constant-time token comparison, malformed JSON
and bad Content-Length return 400 instead of crashing, per-IP rate
limit (100/min, loopback only), path parsed with urlsplit so a query
string cannot bypass route matching.
"""
from __future__ import annotations
import hashlib, hmac, json, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from urllib.parse import urlsplit
from . import __version__
from .agents import ROLES
from .config import Config

MAX_BODY = 64 * 1024
RATE_LIMIT = 100
RATE_WINDOW = 60.0

def make_handler(cfg: Config, charter=None):
    _hits: dict[str, list[float]] = {}
    _lock = Lock()
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass
        def _rate_limited(self) -> bool:
            ip = self.client_address[0]
            now = time.monotonic()
            with _lock:
                window = [t for t in _hits.get(ip, []) if now - t < RATE_WINDOW]
                window.append(now)
                _hits[ip] = window
                return len(window) > RATE_LIMIT
        def _send(self, code, obj):
            try:
                b = json.dumps(obj).encode()
            except (TypeError, ValueError):
                b = b'{"detail": "unserialisable response"}'; code = 500
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b))); self.end_headers()
            try: self.wfile.write(b)
            except (BrokenPipeError, ConnectionResetError): pass
        def _authed(self) -> bool:
            if not cfg.api_token:
                return True
            got = self.headers.get("Authorization") or ""
            return hmac.compare_digest(got, f"Bearer {cfg.api_token}")
        def do_GET(self):
            if self._rate_limited():
                return self._send(429, {"detail": "rate limited"})
            path = urlsplit(self.path).path
            if path == "/health": return self._send(200, {"status": "ok", "version": __version__})
            if path == "/version": return self._send(200, {"version": __version__})
            if path == "/roles": return self._send(200, {"roles": ROLES})
            return self._send(404, {"detail": "not found"})
        def do_POST(self):
            if self._rate_limited():
                return self._send(429, {"detail": "rate limited"})
            if not self._authed():
                return self._send(401, {"detail": "unauthorized"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._send(400, {"detail": "invalid Content-Length"})
            if n < 0 or n > MAX_BODY:
                return self._send(413, {"detail": "body too large"})
            try:
                raw = self.rfile.read(n) if n else b"{}"
                body = json.loads(raw or b"{}")
                if not isinstance(body, dict): raise ValueError("body must be a JSON object")
            except (json.JSONDecodeError, ValueError):
                return self._send(400, {"detail": "invalid JSON body"})
            path = urlsplit(self.path).path
            if path == "/charter/check" and charter is not None:
                url = body.get("url", "")
                if not isinstance(url, str):
                    return self._send(400, {"detail": "url must be a string"})
                return self._send(200, {"url": url, "enrolled": charter.is_enrolled_url(url)})
            return self._send(404, {"detail": "not found"})
    return H

def serve(cfg: Config, charter=None):
    errs = cfg.validate()
    if errs:
        raise ValueError("invalid config: " + "; ".join(errs))
    ThreadingHTTPServer((cfg.bind_host, cfg.bind_port), make_handler(cfg, charter)).serve_forever()
