# Security policy

OSPREY is defensive-only: it acts only on hosts/docroots in a signed
Defense Charter. Report a vulnerability in OSPREY itself by opening a
private issue or contacting the maintainer — do not open a public issue
with exploit details.

- Never put a real API token, password, or private key in the repo, in a
  charter, or in an audit log. OSPREY code never logs secrets.
- The loopback API binds 127.0.0.1 only; do not change bind_host to 0.0.0.0.
- XDP enforce mode is opt-in and TTL-bound; start in monitor mode.
- A4 actions (isolate, key rotation, wipe) are never automatic.
