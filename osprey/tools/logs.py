"""Suspicious-pattern scan of YOUR OWN logs (read-only, pattern only).

Patterns: SQL injection probes, path traversal, webshell access,
command-injection markers, and login-form probing. A match is a
triage lead, not a conviction — legitimate traffic can trip patterns.
"""
from __future__ import annotations
import re
PATTERNS = {
    "sql_injection": r"(?i)(union\s+select|or\s+1\s*=\s*1|'\s*or\s*')",
    "path_traversal": r"(\.\./|\.\.\\)",
    "webshell_access": r"(?i)(shell\.php|cmd=|c99|r57|webshell)",
    "command_injection": r"(;|\||&&)\s*(cat|wget|curl|id|whoami)\b",
    "login_probing": r"(?i)(wp-login|/login|/admin).*(\?.*(password|passwd))?",
}
def scan_log_lines(lines):
    hits = []
    for i, line in enumerate(lines):
        for name, pat in PATTERNS.items():
            if re.search(pat, line):
                hits.append({"line": i + 1, "pattern": name, "text": line.strip()[:200]})
                break
    return hits
