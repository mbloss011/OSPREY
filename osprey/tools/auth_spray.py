"""Password-spray detection on YOUR OWN auth logs (ARTEX pattern).

Input: a list of {ip, user, success} events from your own system.
Output: two signals, no action by itself.
- per-IP: many failures, few successes (classic spray / brute force)
- per-user: failures from many distinct IPs (distributed spray)
Thresholds are proposals, not verdicts; lockout/MFA is an A2 proposal.
"""
from __future__ import annotations
from collections import Counter, defaultdict

def detect_spray(events, fail_threshold=20, user_ip_threshold=5):
    per_ip_fail, per_ip_ok = Counter(), Counter()
    user_ips = defaultdict(set)
    for e in events:
        ip, user = e.get("ip") or "?", e.get("user") or "?"
        if e.get("success"):
            per_ip_ok[ip] += 1
        else:
            per_ip_fail[ip] += 1
            user_ips[user].add(ip)
    ip_hits = [{"ip": ip, "failures": n, "successes": per_ip_ok[ip]}
               for ip, n in per_ip_fail.items() if n >= fail_threshold]
    user_hits = [{"user": u, "distinct_ips": len(ips)}
                 for u, ips in user_ips.items() if len(ips) >= user_ip_threshold]
    return {"per_ip_spray": sorted(ip_hits, key=lambda x: -x["failures"]),
            "distributed_spray_users": sorted(user_hits, key=lambda x: -x["distinct_ips"])}
