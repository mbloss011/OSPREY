# OSPREY edge: BPF/XDP realtime detection + monitoring

Defensive only, enrolled hosts only. The XDP program sits in the kernel
path and *observes* — it does not drop anything unless you explicitly
enable enforce mode with a signed charter and a TTL-bound blocklist.

## What it detects, in realtime
- SYN flood: many TCP SYNs from one source in a window
- Port scan: many distinct destination ports from one source
- Rate burst: many packets from one source in a window
- Sensitive-port access: 22, 3389, 6379, 27017, 8000, 8080, 8443 (observe only)

The same logic lives in testable Python (`osprey/tools/xdp_monitor.py`,
16+ tests pass in the sandbox) and in kernel C (`bpf/xdp_osprey.c`).
The C program emits ringbuf events; the Python monitor turns events
into A0/A1 proposals for the decision engine — it never blocks by itself.

## Target-host requirements
- Linux kernel >= 5.15 with BTF, root, an enrolled host + interface
- `apt install clang libbpf-dev bpftool` (Debian/Ubuntu)
- Build: `make -C edge` (produces `xdp_osprey.o`)
- Attach: see `edge/loader.py` — `attach_cmd(iface, mode="generic")`
  (use `native` when the driver supports it; `generic` is the safe fallback)
- Detach any time: `bpftool net detach xdp dev <iface>`, or touch
  `/etc/osprey/DISARM` to stop the userspace monitor alerting.

## What is NOT verified here
The C program was **not compiled in the sandbox** — no clang, Go,
bpftool, or libbpf headers there, and no /sys/fs/bpf. Compile it on the
target host (`make -C edge` after installing clang + libbpf-dev) before
attaching it to a live interface. Start in monitor mode, watch the
events for a day, and only then consider enforce mode. (The CI workflow
file is local-only in v0.3 — the GitHub App cannot push workflow files.)
