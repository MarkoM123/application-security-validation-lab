# False Positive Tuning

## Why False Positives Matter

- They create operational friction for real users and clients.
- They reduce trust in AppSec controls.
- They can cause teams to disable useful protections.

Effective AppSec/WAF onboarding requires protecting the app **without degrading legitimate behavior**.

## Monitor-to-Enforce Strategy

1. Start with `LOG_ONLY` for lower-confidence signals.
2. Use `CHALLENGE` for medium confidence or burst patterns.
3. Move to `BLOCK` only after:
   - low false-positive evidence
   - route-specific validation
   - baseline traffic review

## Practical Tuning Workflow

1. Export legitimate flagged requests.
2. Group by triggered rule IDs.
3. Identify common benign client patterns (legacy user-agents, integration payloads).
4. Narrow rules with route/method/header scope.
5. Re-run replay datasets after each change.
6. Document impact and decisions.

## Validation Before Hard Enforcement

- Verify safe requests remain `ALLOW`.
- Verify suspicious high-confidence scenarios still `CHALLENGE`/`BLOCK`.
- Track mismatches between expected and actual action.
- Confirm API consumers are not unintentionally impacted.

## Rule Tuning Examples in This Lab

- `HDR-003`: content-type strictness can flag legacy clients.
- `RATE-003`: repeated fingerprint detection may catch benign polling.
- `API-004`: object-id anomaly ranges require service-specific calibration.
