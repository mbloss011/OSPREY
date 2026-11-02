---
name: detect-bot-swarm
description: Detect AI-agent / bot swarms probing your own site from your own request logs, and propose tarpits and rate limits.
---
1. Run osprey.tools.bot_swarm.analyze_requests on your own logs.
2. Probing IPs -> A1 tarpit/rate-limit with TTL. Swarm-wide patterns -> A2 WAF rule, canary + auto-rollback.
3. Never retaliate against a source IP and never block a whole ASN without approval.
