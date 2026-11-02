---
name: defend-api-abuse
description: Defend your own API from enumeration, token sharing and rate abuse — authz review, per-token limits, no auto-ban.
---
1. Run osprey.tools.api_abuse.analyze_api on your own API logs.
2. Enumeration -> per-token rate limit + authz audit (A1/A2). Shared tokens -> rotate + scope down.
3. Never expose object IDs sequentially where you can use opaque IDs.
