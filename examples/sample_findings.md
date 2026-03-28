# Sample Findings

## Detection Highlights

- Path traversal/admin probing produced high-confidence blocks.
- Malformed JSON and suspicious payload markers were blocked on sensitive routes.
- Missing auth headers on sensitive API paths were challenged.
- Repeated login attempts triggered rate-based challenge behavior.

## Tuning Highlights

- `HDR-003` can flag legitimate text/plain integrations for JSON endpoints.
- `RATE-003` can challenge legitimate high-frequency polling clients.
- These are good candidates for staged rollout and route-specific tuning.
