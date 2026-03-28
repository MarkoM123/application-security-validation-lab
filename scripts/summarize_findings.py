"""Generate concise AppSec findings summary in markdown format."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.run_validation import _evaluate, _load_requests


def _load_results(validation_file: Path, cases_dir: Path, files: List[str]) -> List[Dict[str, Any]]:
    if validation_file.exists():
        data = json.loads(validation_file.read_text(encoding="utf-8"))
        return data.get("results", [])
    requests = _load_requests(cases_dir, files)
    return _evaluate(requests)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Create high-level AppSec summary markdown.")
    parser.add_argument(
        "--validation-input",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "reports" / "validation_results.json",
        help="Validation JSON file path.",
    )
    parser.add_argument(
        "--cases-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "test_cases",
        help="Path to test case directory if validation file is missing.",
    )
    parser.add_argument(
        "--files",
        type=str,
        default="safe_requests.json,suspicious_requests.json,api_requests.json,edge_cases.json",
        help="Comma-separated file list for fallback evaluation.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "reports" / "appsec_summary.md",
        help="Summary markdown output path.",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    files = [item.strip() for item in args.files.split(",") if item.strip()]
    results = _load_results(args.validation_input, args.cases_dir, files)

    action_counts = Counter(item.get("actual_action", "UNKNOWN") for item in results)
    severity_counts = Counter(item.get("severity", "UNKNOWN") for item in results)
    high_risk = [item for item in results if item.get("actual_action") in {"BLOCK", "CHALLENGE"}]
    legitimate_flagged = [item for item in results if item.get("legitimate") and item.get("actual_action") != "ALLOW"]

    lines = [
        "# AppSec Summary",
        "",
        "## Core Metrics",
        "",
        f"- Total requests: **{len(results)}**",
        f"- ALLOW: **{action_counts.get('ALLOW', 0)}**",
        f"- LOG_ONLY: **{action_counts.get('LOG_ONLY', 0)}**",
        f"- CHALLENGE: **{action_counts.get('CHALLENGE', 0)}**",
        f"- BLOCK: **{action_counts.get('BLOCK', 0)}**",
        "",
        "## Severity Distribution",
        "",
        *[f"- {name}: {count}" for name, count in sorted(severity_counts.items())],
        "",
        "## High-Risk Review Queue",
        "",
        *[
            f"- `{item.get('request_id')}` {item.get('actual_action')} {item.get('method')} {item.get('path')} (score={item.get('score')})"
            for item in high_risk[:12]
        ],
        "",
        "## Legitimate Requests Flagged",
        "",
        f"- Candidate count: **{len(legitimate_flagged)}**",
        *[
            f"- `{item.get('request_id')}` flagged as {item.get('actual_action')} on {item.get('path')}"
            for item in legitimate_flagged[:12]
        ],
        "",
        "## Operational Notes",
        "",
        "- Keep monitor-first rollout for new rule families.",
        "- Promote only high-confidence detections to hard block.",
        "- Revisit API and rate rules with production traffic baseline.",
    ]

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    print(f"Summary written to: {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
