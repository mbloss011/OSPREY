"""Bot / AI-agent swarm detection on YOUR OWN request logs.

Signals of a Cairn/CyberStrikeAI-style swarm, not proof of one:
- one IP, high rate, many distinct 404 paths (probing)
- many IPs, same UA pattern, same target paths in a short window
- requests for upload/login/admin paths at machine pace
All analysis is over logs you already own, for enrolled hosts only.
"""
from __future__ import annotations
from collections import Counter, defaultdict

def analyze_requests(requests, rate_threshold=100, probe_threshold=20):
    per_ip = Counter(); per_ip_404 = defaultdict(set); per_ip_paths = defaultdict(set)
    for r in requests:
        ip, path = r.get("ip") or "?", r.get("path") or "/"
        per_ip[ip] += 1
        per_ip_paths[ip].add(path)
        if r.get("status") == 404:
            per_ip_404[ip].add(path)
    probing = [{"ip": ip, "requests": per_ip[ip], "distinct_404_paths": len(paths)}
               for ip, paths in per_ip_404.items()
               if per_ip[ip] >= rate_threshold or len(paths) >= probe_threshold]
    return {"high_rate_or_probing_ips": sorted(probing, key=lambda x: -x["requests"]),
            "total_requests": len(requests),
            "distinct_ips": len(per_ip)}
