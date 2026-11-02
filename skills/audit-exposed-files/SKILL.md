---
name: audit-exposed-files
description: Audit your own site for exposed secrets and internals — .env, .git, backups, phpinfo, debug endpoints.
---
1. Supply your own public path inventory; run osprey.tools.exposure.audit_paths.
2. Remove each hit from the webroot or deny it in server config; rotate any secret that was ever public.
3. Re-audit after the fix and keep the inventory in the audit ledger.
