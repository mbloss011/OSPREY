---
name: monitor-xdp-edge
description: Run OSPREY's BPF/XDP realtime edge monitor on an enrolled host — monitor mode first, enforce only with approval.
---
1. Confirm enrolment for the host + interface, and that the charter covers XDP.
2. Build on the target host (`make -C edge`), attach in generic mode, watch ringbuf events via `osprey xdp-monitor`.
3. Start in monitor mode (pass all, alert only). Enforce mode is A2: approval + TTL blocklist + rollback (detach) plan.
4. Kill switch: `bpftool net detach xdp dev <iface>` or touch /etc/osprey/DISARM.
