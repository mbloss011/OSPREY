# Changelog

## 0.3.1 — 2026-11-28: Logo
- OSPREY eagle logo added to the README (`brand/osprey-logo.png`, 1128x944, the same mark used on matthewbloss.com). No code changes.

## 0.3.0 — 2026-11-28: Robustness + BPF/XDP realtime detection
- Hardened charter (urllib parsing, duplicate/invalid host checks, warnings for missing docroots), config (bad env values rejected, loopback enforced), audit ledger (corrupt lines fail verification instead of crashing), kill switch (thread-safe), LLM (transport errors wrapped), server (threading, 64 KiB body cap, constant-time token compare, 400s for bad JSON, per-IP rate limit, /version), CLI (clean errors, no tracebacks for bad input), tools (missing keys / negative sizes / unreadable files tolerated).
- BPF/XDP realtime detection: `edge/bpf/xdp_osprey.c` (monitor-first, ringbuf events, SYN flood / port scan / rate burst / sensitive ports), `osprey/tools/xdp_monitor.py` (same logic, testable in Python), `edge/loader.py`, `edge/deploy/osprey-xdp.service`, `osprey xdp-monitor` CLI, skills `monitor-xdp-edge` and `detect-port-scan`.
- CI file (.github/workflows/ci.yml, Python 3.11/3.12 + XDP compile job) is LOCAL-ONLY in v0.3: the GitHub App cannot push workflow files (403 on create tree), so it is not in the repo yet — add it via the GitHub web UI if you want CI, or grant the App workflow permission. SECURITY.md added. 26 tests pass.
- XDP C program was NOT compiled in the sandbox (no clang/libbpf/bpftool there); compile it on the target host with `make -C edge` after installing clang + libbpf-dev.

## 0.2.0 — 2026-11-02: Broad defensive coverage
- 12 new skills (17 total), 10 new tool modules, 16 tests.

## 0.1.0 — 2026-10-29: Scaffold
- Charter, A0–A4, audit ledger, kill switch, 10 agent roles, 5 skills, 11 tests.
