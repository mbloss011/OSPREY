---
name: verify-backups
description: Verify enrolled-site backups actually restore — manifest, hashes, age, and an isolated test restore.
---
1. Run osprey.tools.backup.verify_backup against your manifest + inventory.
2. Missing/changed/stale backups are incidents, not warnings: fix the backup job first.
3. Test-restore to an isolated host (A3, approved window) before you ever need it for real.
