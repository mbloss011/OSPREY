# OSPREY architecture (v0.1, rebuilt from scratch)

Guide, not copy: CADENCE supplies the shape — local-first Python, OpenAI-compatible
LLM adapter (LM Studio default, mock mode), skills as folders (agentskills.io layout),
loopback-only web, bearer token, sandbox verify commands, fleet coordinator+workers.
The Sentinel tarball supplies the defensive tools — enrollment charter, A0-A4 action
classes, kill switch, hash-chained audit, decision layers (guardrails -> SSVC-style
triage -> risk score), and a validation lab gate before any patch is published.

```
enrolled site/host
  -> scout (own surface) -> triage (small model + rules) -> analyst
  -> forensics / hardening / coder (sandbox, verify commands)
  -> validator (lab pass required) -> proposal (A0-A4)
  -> decision: auto (A0 / A1-if-thresholds) | approval | canary | two-person (A4)
  -> action + hash-chained audit + kill-switch check at every step
```

v0.1 ships: charter, config, LLM adapter + mock, A0-A4, audit ledger, kill switch,
10 agent cards, webshield tools (headers, upload forms, Magento CVE-2026-75650,
exposed-panel check, webshell patterns), integrity diff, secret scan, loopback API,
CLI, 5 skills, 11 tests. No network scanning, no XDP, no NATS — those are Phase 2
(Go edge agent + JetStream backbone, ported as a fresh implementation, not a copy).

## v0.2 (2026-11-02)
- 10 new tool modules: auth_spray, bot_swarm, uploads, exposure, sessions,
  logs, backup, api_abuse, brand, incident. All pure functions over data
  you already own (your logs, your inventory, your config as data).
- 12 new skills, 17 total. CLI adds upload-check and spray-check.
- Tests: 16 total (11 v0.1 + 5 v0.2 groups), all passing. Version 0.2.0.
- Still no live scanning of arbitrary hosts, no XDP, no NATS — those stay
  Phase 2, and the enrolled-only charter still gates every check.

## v0.3 (2026-11-28)
- Robustness pass: typed errors (osprey/errors.py), logging, config/charter/audit/server/LLM/CLI/tool hardening, 26 tests.
- XDP edge: edge/bpf/xdp_osprey.c + osprey/tools/xdp_monitor.py (mirrored logic) + edge/loader.py + edge/deploy/osprey-xdp.service. Monitor-first; enforce is opt-in A2.
