"""Risk scoring logic for request evaluation."""

from __future__ import annotations

from typing import Dict, List

from waf.request_inspector import RequestContext


CRITICAL_ROUTES = {"/login", "/api/profile", "/api/orders", "/api/update-email"}


def _severity_from_score(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 55:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "INFO"


def calculate_score(triggered_rules: List[Dict[str, str]], context: RequestContext) -> Dict[str, str | int]:
    """Calculate score and severity from triggered rules and route context."""
    score = sum(int(rule.get("weight", 0)) for rule in triggered_rules)

    if context.path_lower in CRITICAL_ROUTES and triggered_rules:
        score += 10
    if context.malformed_json:
        score += 10
    if context.body_length > 1000 and triggered_rules:
        score += 5

    score = min(score, 100)
    return {"score": score, "severity": _severity_from_score(score)}
