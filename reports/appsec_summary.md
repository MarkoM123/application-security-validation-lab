# AppSec Summary

## Core Metrics

- Total requests: **39**
- ALLOW: **23**
- LOG_ONLY: **2**
- CHALLENGE: **7**
- BLOCK: **7**

## Severity Distribution

- CRITICAL: 1
- HIGH: 4
- INFO: 23
- MEDIUM: 11

## High-Risk Review Queue

- `susp-001` BLOCK GET /../../etc/passwd (score=50)
- `susp-002` BLOCK GET /admin (score=45)
- `susp-003` BLOCK POST /login (score=95)
- `susp-004` BLOCK POST /search (score=55)
- `susp-005` CHALLENGE POST /contact (score=30)
- `susp-006` BLOCK POST /login (score=70)
- `susp-rate-6` CHALLENGE POST /login (score=45)
- `api-001` CHALLENGE GET /api/profile (score=50)
- `api-002` CHALLENGE GET /api/orders (score=40)
- `api-003` BLOCK POST /api/orders (score=55)
- `api-006` CHALLENGE POST /api/update-email (score=60)
- `edge-002` BLOCK GET /.git/config (score=40)

## Legitimate Requests Flagged

- Candidate count: **2**
- `edge-001` flagged as LOG_ONLY on /search
- `edge-repeat-9` flagged as CHALLENGE on /products

## Operational Notes

- Keep monitor-first rollout for new rule families.
- Promote only high-confidence detections to hard block.
- Revisit API and rate rules with production traffic baseline.
