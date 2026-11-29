---
name: detect-port-scan
description: Detect port scans against an enrolled host from XDP events or your own flow logs, and propose TTL blocks.
---
1. Feed events to osprey.tools.xdp_monitor.XdpMonitor (window 60s, 20 distinct ports default).
2. A port-scan alert is an A1 proposal (TTL block), not an auto-block. Correlate with the request log first.
3. Never block a whole ASN or a shared NAT range without approval — collateral is the failure mode.
