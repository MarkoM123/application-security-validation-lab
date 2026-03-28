"""Select response action from score and matched rule intent."""

from __future__ import annotations

from typing import Dict, List


ACTION_ORDER = {"ALLOW": 0, "LOG_ONLY": 1, "CHALLENGE": 2, "BLOCK": 3}


def _max_action(actions: List[str]) -> str:
    if not actions:
        return "ALLOW"
    return sorted(actions, key=lambda item: ACTION_ORDER.get(item, 0))[-1]


def determine_action(score: int, triggered_rules: List[Dict[str, str]]) -> Dict[str, str | List[str]]:
    """Choose ALLOW/LOG_ONLY/CHALLENGE/BLOCK from score and rule hints."""
    hinted_actions = [str(rule.get("default_action", "LOG_ONLY")).upper() for rule in triggered_rules]
    strictest_hint = _max_action(hinted_actions)

    if score >= 80:
        threshold_action = "BLOCK"
    elif score >= 55:
        threshold_action = "CHALLENGE"
    elif score >= 30:
        threshold_action = "LOG_ONLY"
    else:
        threshold_action = "ALLOW"

    chosen = _max_action([strictest_hint, threshold_action])
    rationale = [
        f"threshold_action={threshold_action}",
        f"strictest_rule_hint={strictest_hint}",
        f"triggered_rules={len(triggered_rules)}",
    ]
    return {"action": chosen, "rationale": rationale}
