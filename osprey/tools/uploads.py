"""Secure-upload validation (the web-shell foothold, closed at the door).

Rules: allowlist extensions only, size cap, no double extensions that
smuggle an executable (.php.jpg is still a red flag to review, not an
auto-block of a legitimate image), store outside the webroot, never
execute an uploaded file. This validates a proposed upload; it does
not run, open, or serve it.
"""
from __future__ import annotations
from pathlib import Path

ALLOWED = {"jpg", "jpeg", "png", "gif", "webp", "pdf", "txt", "csv"}
EXECUTABLE = {"php", "php5", "phtml", "asp", "aspx", "jsp", "sh", "exe", "cgi", "pl"}

def validate_upload(filename: str, size_bytes: int, max_bytes: int = 10 * 1024 * 1024):
    parts = Path(filename).name.lower().split(".")
    ext = parts[-1] if len(parts) > 1 else ""
    issues = []
    if ext in EXECUTABLE:
        issues.append("executable_extension_refused")
    if ext not in ALLOWED:
        issues.append("extension_not_allowlisted")
    if len(parts) > 2 and parts[-2] in EXECUTABLE:
        issues.append("double_extension_review")
    if not isinstance(size_bytes, int) or size_bytes < 0:
        issues.append("invalid_size")
    elif size_bytes > max_bytes:
        issues.append("over_size_cap")
    if "/" in filename or "\\" in filename or filename.startswith("."):
        issues.append("path_traversal_or_hidden_name")
    return {"filename": filename, "extension": ext, "ok": not issues, "issues": issues,
            "storage_advice": "store outside webroot, random name, never execute"}
