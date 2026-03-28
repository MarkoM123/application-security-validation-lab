# Application Security Validation Report

## Scope

- Lab: `application-security-validation-lab`
- Total requests evaluated: **39**

## Action Distribution

- ALLOW: **23**
- LOG_ONLY: **2**
- CHALLENGE: **7**
- BLOCK: **7**

## Blocked Request Types

- `susp-001` GET /../../etc/passwd
- `susp-002` GET /admin
- `susp-003` POST /login
- `susp-004` POST /search
- `susp-006` POST /login
- `api-003` POST /api/orders
- `edge-002` GET /.git/config

## Suspicious Categories Observed

- `api`: 5
- `header`: 8
- `path`: 3
- `rate`: 2
- `request`: 5

## Top Triggered Rules

- `HDR-002`: 6 hits
- `REQ-003`: 2 hits
- `API-001`: 2 hits
- `PATH-002`: 1 hits
- `PATH-001`: 1 hits
- `HDR-001`: 1 hits
- `REQ-002`: 1 hits
- `REQ-005`: 1 hits

## False Positive Candidates

- Candidate count: **2**
- `edge-001` -> LOG_ONLY on /search
- `edge-repeat-9` -> CHALLENGE on /products

## False Negative Candidates

- Candidate count: **0**

## Recommended Tuning Areas

- Review header strictness (`HDR-002`, `HDR-003`) for known legacy clients.
- Keep high-confidence block rules for traversal/admin probing in enforce mode.
- Stage rate controls from challenge to block only after baseline traffic profiling.
- Add app-aware allowlists for monitored automation clients to reduce noise.
