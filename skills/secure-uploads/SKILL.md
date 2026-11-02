---
name: secure-uploads
description: Close the web-shell upload foothold on an enrolled site — allowlist, size cap, storage outside webroot, never execute uploads.
---
1. Inventory every upload form (webshield.find_upload_forms) and validate each with osprey.tools.uploads.validate_upload.
2. Fix: extension allowlist, size cap, random stored names, storage outside webroot, Content-Disposition + noexec on the upload dir.
3. Any executable upload found is quarantine-first, delete never auto (A4 territory).
