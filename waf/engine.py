"""WAF-like engine that loads rules and classifies incoming requests."""

from __future__ import annotations

import datetime as dt
import json
import re
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Tuple

from waf.request_inspector import RequestContext, inspect_request
from waf.response_actions import determine_action
from waf.scoring import calculate_score

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    yaml = None


class RuleLoadError(Exception):
    """Raised when rule files cannot be parsed."""


class WAFEngine:
    """Evaluate requests using path/header/payload/API/rate rules."""

    RULE_FILES = {
        "request": "request_rules.yaml",
        "header": "header_rules.yaml",
        "path": "path_rules.yaml",
        "api": "api_rules.yaml",
        "rate": "rate_rules.yaml",
    }

    def __init__(self, rules_dir: Path):
        self.rules_dir = rules_dir.resolve()
        self.rules = self._load_rules()
        self._rate_counters: Dict[str, Deque[float]] = defaultdict(deque)

    def reset_state(self) -> None:
        """Reset stateful counters (for deterministic replay sessions)."""
        self._rate_counters = defaultdict(deque)

    def _load_file(self, path: Path) -> Dict[str, Any]:
        if not path.exists():
            raise RuleLoadError(f"Rule file not found: {path}")
        raw = path.read_text(encoding="utf-8")

        data = None
        if yaml is not None:
            try:
                data = yaml.safe_load(raw)
            except yaml.YAMLError:
                data = None

        if data is None:
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise RuleLoadError(
                    f"Failed parsing {path}. Install PyYAML or keep rule file JSON-compatible."
                ) from exc

        if not isinstance(data, dict):
            raise RuleLoadError(f"Rule document root must be a mapping: {path}")
        return data

    def _load_rules(self) -> Dict[str, List[Dict[str, Any]]]:
        loaded: Dict[str, List[Dict[str, Any]]] = {}
        for category, filename in self.RULE_FILES.items():
            file_path = self.rules_dir / filename
            data = self._load_file(file_path)
            rules = data.get("rules", [])
            if not isinstance(rules, list):
                raise RuleLoadError(f"Invalid 'rules' section in {file_path}")
            loaded[category] = [rule for rule in rules if isinstance(rule, dict)]
        return loaded

    @staticmethod
    def _match_methods(rule: Dict[str, Any], method: str) -> bool:
        methods = rule.get("methods", [])
        if not methods:
            return True
        return method.upper() in {str(item).upper() for item in methods}

    @staticmethod
    def _path_matches(match: Dict[str, Any], path: str) -> bool:
        path_lower = path.lower()
        regex = match.get("path_regex")
        if regex and re.search(str(regex), path, flags=re.IGNORECASE):
            return True
        contains = match.get("path_contains")
        if contains:
            values = contains if isinstance(contains, list) else [contains]
            if any(str(value).lower() in path_lower for value in values):
                return True
        prefix = match.get("path_prefix")
        if prefix and path_lower.startswith(str(prefix).lower()):
            return True
        exact = match.get("path_exact")
        if exact and path == str(exact):
            return True
        paths = match.get("paths")
        if isinstance(paths, list) and path in {str(item) for item in paths}:
            return True
        return False

    @staticmethod
    def _add_trigger(
        triggered: List[Dict[str, Any]],
        category: str,
        rule: Dict[str, Any],
        detail: str,
    ) -> None:
        triggered.append(
            {
                "rule_id": rule.get("id", f"{category.upper()}-UNNAMED"),
                "category": category,
                "description": rule.get("description", "No description"),
                "severity": str(rule.get("severity", "medium")).upper(),
                "weight": int(rule.get("weight", 0)),
                "default_action": str(rule.get("default_action", "LOG_ONLY")).upper(),
                "detail": detail,
            }
        )

    def _evaluate_path_rules(self, context: RequestContext, triggered: List[Dict[str, Any]]) -> None:
        for rule in self.rules.get("path", []):
            if not self._match_methods(rule, context.method):
                continue
            if self._path_matches(rule.get("match", {}), context.path):
                self._add_trigger(triggered, "path", rule, f"path={context.path}")

    def _evaluate_header_rules(self, context: RequestContext, triggered: List[Dict[str, Any]]) -> None:
        for rule in self.rules.get("header", []):
            if not self._match_methods(rule, context.method):
                continue
            match = rule.get("match", {})
            matched = False

            required_header = match.get("require_header")
            if required_header and str(required_header).lower() not in context.headers:
                path_filter = match.get("paths")
                if not path_filter or context.path in set(path_filter):
                    matched = True

            user_agent_regex = match.get("user_agent_regex")
            if user_agent_regex and re.search(str(user_agent_regex), context.user_agent, flags=re.IGNORECASE):
                matched = True

            content_type_prefix = match.get("content_type_required_prefix")
            if content_type_prefix:
                paths = match.get("paths", [])
                path_ok = not paths or context.path in set(paths)
                if path_ok and context.method in {"POST", "PUT", "PATCH"}:
                    if not context.content_type.lower().startswith(str(content_type_prefix).lower()):
                        matched = True

            header_regex = match.get("header_regex", {})
            if isinstance(header_regex, dict):
                for header_name, pattern in header_regex.items():
                    header_value = context.headers.get(str(header_name).lower(), "")
                    if re.search(str(pattern), header_value, flags=re.IGNORECASE):
                        matched = True
                        break

            if matched:
                self._add_trigger(triggered, "header", rule, f"headers={context.headers}")

    def _evaluate_request_rules(self, context: RequestContext, triggered: List[Dict[str, Any]]) -> None:
        for rule in self.rules.get("request", []):
            if not self._match_methods(rule, context.method):
                continue
            match = rule.get("match", {})
            matched = False

            max_params = match.get("max_params")
            if isinstance(max_params, int) and context.param_count > max_params:
                matched = True

            max_body_length = match.get("max_body_length")
            if isinstance(max_body_length, int) and context.body_length > max_body_length:
                matched = True

            keyword_regex = match.get("keyword_regex")
            if keyword_regex and re.search(str(keyword_regex), context.combined_text, flags=re.IGNORECASE):
                matched = True

            encoded_regex = match.get("encoded_regex")
            if encoded_regex and re.search(str(encoded_regex), context.combined_text, flags=re.IGNORECASE):
                matched = True

            if match.get("malformed_json") and context.malformed_json:
                matched = True

            if matched:
                self._add_trigger(
                    triggered,
                    "request",
                    rule,
                    f"params={context.param_count} body_length={context.body_length}",
                )

    def _evaluate_api_rules(self, context: RequestContext, triggered: List[Dict[str, Any]]) -> None:
        for rule in self.rules.get("api", []):
            if not self._match_methods(rule, context.method):
                continue
            match = rule.get("match", {})
            matched = False

            paths = match.get("paths", [])
            path_prefix = match.get("path_prefix")
            path_in_scope = (
                (isinstance(paths, list) and context.path in set(paths))
                or (path_prefix and context.path_lower.startswith(str(path_prefix).lower()))
            )

            if match.get("require_auth") and path_in_scope and not context.has_auth_header:
                matched = True

            method_not_allowed = match.get("method_not_allowed")
            if isinstance(method_not_allowed, dict):
                for route_path, blocked_methods in method_not_allowed.items():
                    if context.path == str(route_path) and context.method in {
                        str(item).upper() for item in blocked_methods
                    }:
                        matched = True

            numeric_param = match.get("numeric_param")
            if numeric_param and str(numeric_param) in context.params:
                try:
                    numeric_value = int(str(context.params[str(numeric_param)]))
                    min_allowed = int(match.get("min_allowed", 1))
                    max_allowed = int(match.get("max_allowed", 5000))
                    if numeric_value < min_allowed or numeric_value > max_allowed:
                        matched = True
                except ValueError:
                    matched = True

            if matched:
                self._add_trigger(triggered, "api", rule, f"path={context.path} method={context.method}")

    def _trim_counter(self, key: str, now_ts: float, window_seconds: int) -> int:
        bucket = self._rate_counters[key]
        bucket.append(now_ts)
        while bucket and (now_ts - bucket[0]) > window_seconds:
            bucket.popleft()
        return len(bucket)

    def _evaluate_rate_rules(self, context: RequestContext, triggered: List[Dict[str, Any]]) -> None:
        now_ts = context.timestamp.timestamp()
        for rule in self.rules.get("rate", []):
            match = rule.get("match", {})
            method = str(match.get("method", context.method)).upper()
            if context.method != method:
                continue

            path = str(match.get("path", ""))
            path_prefix = str(match.get("path_prefix", ""))
            if path and context.path != path:
                continue
            if path_prefix and not context.path_lower.startswith(path_prefix.lower()):
                continue

            window_seconds = int(match.get("window_seconds", 60))
            threshold = int(match.get("threshold", 10))
            use_fingerprint = bool(match.get("fingerprint", False))
            if use_fingerprint:
                fingerprint = f"{context.method}:{context.path}:{json.dumps(context.params, sort_keys=True)}:{context.body_text}"
                key = f"{rule.get('id', 'RATE')}:{context.client_ip}:{fingerprint}"
            else:
                key = f"{rule.get('id', 'RATE')}:{context.client_ip}"

            count = self._trim_counter(key, now_ts, window_seconds)
            if count > threshold:
                self._add_trigger(
                    triggered,
                    "rate",
                    rule,
                    f"client={context.client_ip} count={count} window={window_seconds}s",
                )

    def evaluate_request(self, raw_request: Dict[str, Any]) -> Dict[str, Any]:
        """Evaluate one request and return score, action, and triggered rules."""
        context = inspect_request(raw_request)
        triggered: List[Dict[str, Any]] = []

        self._evaluate_path_rules(context, triggered)
        self._evaluate_header_rules(context, triggered)
        self._evaluate_request_rules(context, triggered)
        self._evaluate_api_rules(context, triggered)
        self._evaluate_rate_rules(context, triggered)

        score_result = calculate_score(triggered, context)
        action_result = determine_action(int(score_result["score"]), triggered)

        return {
            "request_id": context.request_id,
            "timestamp": dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
            "method": context.method,
            "path": context.path,
            "client_ip": context.client_ip,
            "score": score_result["score"],
            "severity": score_result["severity"],
            "action": action_result["action"],
            "action_rationale": action_result["rationale"],
            "triggered_rules": sorted(triggered, key=lambda item: int(item.get("weight", 0)), reverse=True),
        }

    def evaluate_requests(self, requests: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Evaluate a list/iterable of requests in sequence."""
        return [self.evaluate_request(item) for item in requests]
