# Interview Notes

## 30-Second Project Pitch

"I built `application-security-validation-lab` to simulate how an AppSec or WAF engineer onboards a web app behind application-layer protections. The project inspects requests, scores risk, classifies each request as allow/log/challenge/block, replays safe and suspicious traffic sets, and exports reports for tuning false positives and API-specific concerns."

## What This Project Demonstrates

- practical WAF onboarding mindset, not just static rules
- balancing detection quality and application stability
- request normalization and multi-layer rule evaluation
- API-focused risk modeling (auth assumptions, object access signals, method misuse)
- repeatable security validation with reporting artifacts

## Why It Matters for AppSec Roles

- Real AppSec work often includes tuning controls around live product behavior.
- Blocking everything is not realistic; staged enforcement and false-positive analysis are critical.
- This project demonstrates judgment around detection confidence and rollout strategy.

## Architecture Talking Points

1. **FastAPI demo app**
   - Safe endpoints with realistic route mix.
2. **WAF-like engine**
   - Path/header/request/API/rate checks from YAML rules.
3. **Action model**
   - `ALLOW`, `LOG_ONLY`, `CHALLENGE`, `BLOCK` based on score + rule hints.
4. **Replay + reporting**
   - Deterministic test cases and summary/report scripts.

## Tradeoffs and Limitations

- Rule logic is heuristic and intentionally simplified.
- No real reverse proxy integration in this version.
- Token handling is simulated, not production-grade identity validation.
- No full traffic context (session/device reputation/geo intel).

## How to Discuss False Positives

- Mention monitor-first approach for uncertain rules.
- Show that legitimate flagged traffic is exported for tuning.
- Explain rule-scope narrowing (path/method/header-specific) before enforcement.

## How to Discuss False Negatives

- Compare expected vs actual outcomes from replay datasets.
- Treat misses as candidate improvements (new patterns, tighter route context).
- Prioritize gaps by route criticality and abuse likelihood.

## Real-World Extensions

- Integrate with reverse proxy / ModSecurity in shadow mode.
- Add JWT claim validation and API schema enforcement.
- Add CI gates to fail on regression in expected detection outcomes.
- Add dashboarding for rule hit rates, false positive trends, and tuning decisions.
