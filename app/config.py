"""Application configuration for the AppSec validation lab."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    """Runtime settings for app and WAF behavior."""

    app_name: str = "application-security-validation-lab"
    app_version: str = "1.0.0"
    waf_mode: str = os.getenv("APPSEC_WAF_MODE", "enforce").lower()

    def normalized_waf_mode(self) -> str:
        """Return a supported WAF mode."""
        if self.waf_mode in {"off", "monitor", "enforce"}:
            return self.waf_mode
        return "enforce"


settings = Settings()
