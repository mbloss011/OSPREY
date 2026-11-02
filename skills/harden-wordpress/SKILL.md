---
name: harden-wordpress
description: Harden an enrolled WordPress site — brute-force, xmlrpc, REST enumeration, plugin/theme vuln triage. Enrolled hosts only.
---
1. Confirm enrolment. Inventory core/plugins/themes versions from your own install.
2. Disable or rate-limit xmlrpc, lock down wp-login with rate limiting + MFA, hide version leakage, block REST user enumeration where it is not needed.
3. Triage plugin CVEs against your exact versions; patch-from-advisory for any hit, lab-validated first.
