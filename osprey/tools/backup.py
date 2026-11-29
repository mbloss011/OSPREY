"""Backup verification: a backup you never restored is a hope, not a plan.

Given a manifest {path: sha256} and a function-free inventory of
{path: sha256, mtime_age_days}, check presence, hash match, and age.
Restore testing itself is a human-approved A3 step in the skill.
"""
from __future__ import annotations
def verify_backup(manifest: dict, inventory: dict, max_age_days: int = 7):
    missing, changed, stale = [], [], []
    for path, h in manifest.items():
        inv = inventory.get(path)
        if inv is None:
            missing.append(path)
        elif inv["sha256"] != h:
            changed.append(path)
        elif isinstance(inv, dict) and inv.get("age_days", 0) > max_age_days:
            stale.append(path)
    return {"ok": not (missing or changed), "missing": missing,
            "changed": changed, "stale_over_days": stale,
            "advice": "test-restore to an isolated host before you need it for real"}
