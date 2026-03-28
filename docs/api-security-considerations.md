# API Security Considerations

## 1. Object Access Risks

- APIs that accept identifiers (`order_id`, `user_id`) can expose data if object access checks are weak.
- This lab simulates out-of-range and suspicious ID checks as an early signal, not full authorization enforcement.

## 2. Token Validation Assumptions

- Missing auth headers are treated as suspicious on sensitive routes.
- Real systems should validate token signature, issuer, audience, expiration, and scopes.
- This lab intentionally keeps token logic lightweight for defensive workflow demonstration.

## 3. Sensitive Route Exposure

- `/api/profile`, `/api/orders`, and `/api/update-email` are modeled as sensitive.
- Requests lacking expected auth context should not be silently allowed.
- Unsafe method usage on read-only endpoints is flagged and can be blocked.

## 4. Rate Limiting and Behavior

- API burst patterns and repeated request fingerprints are useful controls.
- Thresholds must be tuned with baseline telemetry to avoid impacting normal clients.
- Different clients (mobile/backend/partner integrations) may need policy exceptions.

## 5. Request Validation Expectations

- Enforce content-type and JSON shape expectations where possible.
- Detect malformed payloads and encoded suspicious input markers.
- Distinguish likely abuse from integration drift to reduce false positives.

## 6. Operational Recommendations

- Track API-specific false positives separately from generic web traffic.
- Use staged rollout by endpoint criticality.
- Pair detection rules with engineering ownership and tuning SLAs.
