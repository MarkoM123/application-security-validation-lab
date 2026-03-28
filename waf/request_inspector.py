"""Request inspection helpers for normalized WAF evaluation context."""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass
from typing import Any, Dict


@dataclass
class RequestContext:
    """Normalized request context consumed by the WAF engine."""

    request_id: str
    timestamp: dt.datetime
    method: str
    path: str
    path_lower: str
    headers: Dict[str, str]
    params: Dict[str, Any]
    body_text: str
    body_length: int
    parsed_json: Any
    malformed_json: bool
    client_ip: str
    user_agent: str
    content_type: str
    has_auth_header: bool
    param_count: int
    combined_text: str


def _normalize_headers(headers: Dict[str, Any] | None) -> Dict[str, str]:
    normalized: Dict[str, str] = {}
    if not headers:
        return normalized
    for key, value in headers.items():
        normalized[str(key).lower()] = str(value)
    return normalized


def _normalize_params(params: Dict[str, Any] | None) -> Dict[str, Any]:
    if not params:
        return {}
    return {str(key): value for key, value in params.items()}


def inspect_request(raw_request: Dict[str, Any]) -> RequestContext:
    """Build a normalized context object from raw request data."""
    method = str(raw_request.get("method", "GET")).upper().strip() or "GET"
    path = str(raw_request.get("path", "/")).strip() or "/"
    headers = _normalize_headers(raw_request.get("headers"))
    params = _normalize_params(raw_request.get("params"))
    body = raw_request.get("body")
    client_ip = str(raw_request.get("client_ip", "unknown")).strip() or "unknown"
    request_id = str(raw_request.get("id", "no-id")).strip() or "no-id"

    if isinstance(body, (dict, list)):
        body_text = json.dumps(body, sort_keys=True)
        parsed_json = body
        malformed_json = False
    elif isinstance(body, bytes):
        body_text = body.decode("utf-8", errors="replace")
        parsed_json = None
        malformed_json = False
    elif body is None:
        body_text = ""
        parsed_json = None
        malformed_json = False
    else:
        body_text = str(body)
        parsed_json = None
        malformed_json = False

    content_type = headers.get("content-type", "")
    if "application/json" in content_type and body_text and parsed_json is None:
        try:
            parsed_json = json.loads(body_text)
        except json.JSONDecodeError:
            malformed_json = True

    params_as_text = json.dumps(params, sort_keys=True)
    combined_text = " ".join([path.lower(), params_as_text.lower(), body_text.lower()])

    timestamp_value = raw_request.get("timestamp")
    if timestamp_value:
        try:
            timestamp = dt.datetime.fromisoformat(str(timestamp_value).replace("Z", "+00:00"))
        except ValueError:
            timestamp = dt.datetime.utcnow()
    else:
        timestamp = dt.datetime.utcnow()

    return RequestContext(
        request_id=request_id,
        timestamp=timestamp,
        method=method,
        path=path,
        path_lower=path.lower(),
        headers=headers,
        params=params,
        body_text=body_text,
        body_length=len(body_text),
        parsed_json=parsed_json,
        malformed_json=malformed_json,
        client_ip=client_ip,
        user_agent=headers.get("user-agent", ""),
        content_type=content_type,
        has_auth_header="authorization" in headers,
        param_count=len(params),
        combined_text=combined_text,
    )
