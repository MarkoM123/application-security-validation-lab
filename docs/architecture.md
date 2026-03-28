# Architecture

## Components

1. **Demo app (`app/`)**
   - FastAPI service with safe endpoints (`/health`, `/products`, `/login`, `/api/*`).
   - No intentional vulnerable behavior.

2. **WAF-like validation layer (`waf/`)**
   - `request_inspector.py`: normalizes incoming request metadata.
   - `engine.py`: loads rule files and evaluates each request.
   - `scoring.py`: assigns risk score/severity.
   - `response_actions.py`: maps findings to `ALLOW`, `LOG_ONLY`, `CHALLENGE`, `BLOCK`.

3. **Rule definitions (`waf/rules/*.yaml`)**
   - `path_rules.yaml`
   - `header_rules.yaml`
   - `request_rules.yaml`
   - `api_rules.yaml`
   - `rate_rules.yaml`

4. **Validation automation (`scripts/`)**
   - replay, summary, report, and false-positive export workflows.

5. **Request datasets (`test_cases/`)**
   - safe, suspicious, API-focused, and edge case scenarios.

## Request Flow

1. Request enters app middleware.
2. WAF engine builds normalized context.
3. Rules are evaluated across categories.
4. Triggered rules produce weighted score.
5. Action is selected (`ALLOW` / `LOG_ONLY` / `CHALLENGE` / `BLOCK`).
6. Request outcome is logged and summarized by scripts.

## Design Intent

- Keep implementation readable and interview-friendly.
- Model realistic AppSec tuning concerns.
- Prioritize deterministic, replayable validation over exploit behavior.
