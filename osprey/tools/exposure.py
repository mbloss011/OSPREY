"""Exposed-file audit for an enrolled site's own path inventory.

Cairn panels, .env files, .git dirs, backups and debug endpoints are
how swarms harvest secrets without breaking anything. Given a list of
paths that exist on YOUR site, flag the sensitive ones. It never probes
a live host — the caller supplies the inventory.
"""
from __future__ import annotations
SENSITIVE = [".env", ".git/config", ".git/", "wp-config.php.bak", ".bak", ".sql",
             "backup.zip", "phpinfo.php", ".DS_Store", "composer.lock"]
def audit_paths(paths):
    hits = []
    for p in paths:
        low = p.lower()
        for s in SENSITIVE:
            if s in low:
                hits.append({"path": p, "matched": s,
                             "advice": "remove from public webroot or deny by server config"})
                break
    return hits
