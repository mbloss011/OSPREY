---
name: detect-password-spray
description: Detect password spraying (ARTEX pattern) in your own auth logs and propose lockout + MFA. Never probe another system.
---
1. Run osprey.tools.auth_spray.detect_spray over your own auth log export.
2. Per-IP hits -> A1 TTL rate-limit proposal. Distributed per-user hits -> A2 MFA + review of any success from those IPs.
3. Preserve the log window read-only before any change.
