"""Safe helper validators used by demo routes."""

from __future__ import annotations

import re


EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def is_reasonable_search_query(query: str) -> bool:
    """Basic shape validation for search input."""
    if not query or len(query.strip()) < 1:
        return False
    if len(query) > 200:
        return False
    return True


def is_valid_email_address(value: str) -> bool:
    """Return True if email has a safe baseline format."""
    return bool(EMAIL_PATTERN.match(value.strip()))


def normalize_token(auth_header: str | None) -> str:
    """Extract bearer token from Authorization header."""
    if not auth_header:
        return ""
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return ""
    return parts[1].strip()
