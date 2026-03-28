# Onboarding Workflow

## How I Would Onboard an Application Behind a WAF

## 1. Understand the Application

- Identify business-critical routes and expected request patterns.
- Document authentication assumptions and API access paths.
- Clarify normal client behavior (browsers, mobile apps, internal services, bots).

## 2. Identify High-Risk Routes

- Prioritize login/auth routes.
- Flag profile/order/account endpoints with sensitive data.
- Mark write operations (`POST`, `PUT`, `PATCH`) as higher scrutiny paths.

## 3. Start in Observation/Learning Mode

- Enable detection with `LOG_ONLY` and selective `CHALLENGE`.
- Collect baseline traffic to understand normal parameter/body/header shapes.
- Track noisy rules before hard enforcement.

## 4. Validate Legitimate Traffic

- Replay known-safe workflows from product and QA teams.
- Confirm safe automation clients do not trigger unnecessary friction.
- Record false-positive candidates early.

## 5. Validate Suspicious Patterns

- Run benign defensive test payloads (OWASP-style pattern simulation).
- Verify high-confidence detections (traversal/admin probing/malformed JSON).
- Confirm scoring and action policy are consistent.

## 6. Tune Rules Iteratively

- Lower confidence: keep `LOG_ONLY`.
- Medium confidence: use `CHALLENGE`.
- High confidence with low false-positive risk: `BLOCK`.
- Use route-specific exceptions where business behavior is known.

## 7. Move to Staged Enforcement

- Stage by endpoint sensitivity and risk class.
- Promote stable high-signal detections first.
- Keep monitoring dashboards and change notes per rule set.

## 8. Monitor False Positives and Drift

- Review false-positive export reports regularly.
- Track API client changes that alter request shape.
- Re-baseline after major product releases.

## 9. Communicate Findings

- Share blocked/challenged categories with engineering.
- Provide concrete tuning recommendations and impact estimates.
- Keep a feedback loop with SRE/platform owners for stability concerns.
