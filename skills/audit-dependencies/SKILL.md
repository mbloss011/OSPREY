---
name: audit-dependencies
description: Audit your own stack's dependencies for known-vulnerable and end-of-life components, then patch-from-advisory.
---
1. Inventory your own lockfiles (composer, npm, pip) — never scan someone else's repo.
2. Cross-check versions against vendor advisories (Magento CVE-2026-75650 is the worked example in webshield).
3. Patch in the lab first; production apply is A3 with a rollback plan.
