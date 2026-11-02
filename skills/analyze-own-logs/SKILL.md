---
name: analyze-own-logs
description: Triage your own web/auth logs for injection, traversal, webshell and probing patterns. Read-only pattern matching.
---
1. Run osprey.tools.logs.scan_log_lines on your own log export.
2. Each hit is a triage lead, not a conviction — correlate with the request log before proposing an action.
3. Propose A1 TTL blocks for confirmed probing; broader rules are A2 canary.
