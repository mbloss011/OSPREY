---
name: harden-sessions
description: Harden session handling on an enrolled site — secure/httponly/samesite cookies, authed session stores, no object serialisation.
---
1. Run osprey.tools.sessions.audit_session_config on your own config as data.
2. Fix: secure + httponly + SameSite=Lax/Strict, rotate on login, auth on memcached/redis, disable object serialisation of untrusted data.
3. Any session-store change is A2/A3: approval + window + rollback plan.
