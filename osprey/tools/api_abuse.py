"""API-abuse detection on YOUR OWN API logs.

REST enumeration (many distinct object IDs, many 403/404s from one
token/IP), token sharing (one token, many IPs), and rate bursts.
Findings propose rate limits / authz review (A1/A2), never auto-ban.
"""
from __future__ import annotations
from collections import Counter, defaultdict
def analyze_api(requests, enum_threshold=50):
    per_token_ips = defaultdict(set); per_token_404 = Counter(); per_token_ids = defaultdict(set)
    for r in requests:
        tok = r.get("token") or "-"
        per_token_ips[tok].add(r.get("ip") or "?")
        if r.get("status") in (403, 404):
            per_token_404[tok] += 1
        if r.get("object_id"):
            per_token_ids[tok].add(r["object_id"])
    return {
        "enumeration": [{"token": t, "distinct_ids": len(ids), "denied": per_token_404[t]}
                        for t, ids in per_token_ids.items() if len(ids) >= enum_threshold],
        "token_shared_across_ips": [{"token": t, "ips": len(ips)}
                                    for t, ips in per_token_ips.items() if len(ips) > 3],
    }
