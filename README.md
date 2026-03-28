# application-security-validation-lab

Defensive AppSec/WAF portfolio project that simulates onboarding a web service behind an application-layer protection workflow, then validating behavior, tuning detections, and documenting findings.

## 1. Project Overview

This lab models a practical **Application Security validation and WAF behavior analysis** workflow:

1. Expose a safe demo web app.
2. Inspect HTTP requests through a WAF-like engine.
3. Classify outcomes as `ALLOW`, `LOG_ONLY`, `CHALLENGE`, or `BLOCK`.
4. Replay safe/suspicious/API/edge request sets.
5. Generate security-focused summaries and reports.

The project is strictly defensive and educational.

## 2. Why This Project Matters

Moving applications behind a WAF is not just a blocking exercise. Real deployments require:

- understanding app behavior first
- avoiding unnecessary disruption
- balancing protection with stability
- tuning false positives without losing meaningful detections

This lab demonstrates that practical tradeoff.

## 3. Skills Demonstrated

- WAF-like detection and action logic
- AppSec onboarding mindset
- HTTP request inspection and classification
- API security awareness and route criticality modeling
- rule tuning and false-positive analysis
- validation replay automation
- security reporting for internal stakeholders

## 4. Architecture

- `app/`: FastAPI demo application with realistic safe endpoints.
- `waf/`: Request inspector, scoring, action logic, and rule engine.
- `waf/rules/*.yaml`: Path, header, request, API, and rate rule sets.
- `test_cases/`: Safe, suspicious, API-focused, and edge request datasets.
- `scripts/`: Replay, validation summary, report generation, and false-positive export.
- `reports/`: Generated markdown summaries and notes.

See `docs/architecture.md` for full flow.

## 5. How to Run

### Install dependencies

```bash
python -m venv .venv
# PowerShell
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Run demo app

```bash
uvicorn app.main:app --reload
```

### Replay prepared requests

```bash
python scripts/replay_requests.py --output reports/replay_results.json
```

### Run full validation summary

```bash
python scripts/run_validation.py
```

### Export reports

```bash
python scripts/generate_report.py
python scripts/summarize_findings.py
python scripts/export_false_positive_cases.py
```

## 6. Security Concepts Covered

- OWASP-style suspicious input pattern handling (defensive simulation only)
- path and header anomaly inspection
- request payload shape validation
- API route protection assumptions
- object access risk signals
- rate/behavior-based request classification
- staged enforcement and false-positive tuning

## 7. Future Improvements

- JWT claim and expiration validation simulation
- CI/CD policy checks on pull requests
- API schema-aware payload validation (OpenAPI-driven)
- interactive rule tuning dashboard
- request replay UI for analyst workflows
- reverse proxy / ModSecurity integration mode
- per-environment policy profiles (`dev`, `staging`, `prod`)

## Safety Notice

This repository is built for defensive security engineering practice only. It does not include exploit chaining, brute force tooling, credential stuffing, malware behavior, or unauthorized access automation.
