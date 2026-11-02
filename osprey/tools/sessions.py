"""Session-store hardening audit (memcached / PHP-object chain, Cairn-style).

Given your own session configuration as data, flag insecure settings.
It does not connect to any store, read any session, or deserialize
anything — that chain is exactly what gets exploited, so OSPREY never
runs it on untrusted input.
"""
from __future__ import annotations
def audit_session_config(cfg: dict):
    issues = []
    if not cfg.get("secure_cookie"): issues.append("cookie_without_secure_flag")
    if not cfg.get("httponly"): issues.append("cookie_without_httponly")
    if cfg.get("samesite", "").lower() not in ("lax", "strict"):
        issues.append("samesite_not_lax_or_strict")
    if cfg.get("store") == "memcached" and not cfg.get("store_auth"):
        issues.append("memcached_without_auth — unauthenticated write = session takeover risk")
    if cfg.get("allow_object_serialization"):
        issues.append("object_serialization_enabled — unsafe handling of saved objects")
    if not cfg.get("session_rotation_on_login"):
        issues.append("no_session_rotation_on_login")
    return {"ok": not issues, "issues": issues}
