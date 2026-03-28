"""Export legitimate requests flagged by WAF as false-positive candidates."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.run_validation import _evaluate, _load_requests  # reuse validated workflow


def _false_positive_candidates(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    candidates = []
    for item in results:
        if item.get("legitimate") and item.get("actual_action") in {"LOG_ONLY", "CHALLENGE", "BLOCK"}:
            candidates.append(
                {
                    "request_id": item.get("request_id"),
                    "source_file": item.get("source_file"),
                    "method": item.get("method"),
                    "path": item.get("path"),
                    "actual_action": item.get("actual_action"),
                    "expected_action": item.get("expected_action"),
                    "score": item.get("score"),
                    "triggered_rules": [rule.get("rule_id") for rule in item.get("triggered_rules", [])],
                }
            )
    return candidates


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Export false-positive candidates from request results.")
    parser.add_argument(
        "--cases-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "test_cases",
        help="Path to request case directory.",
    )
    parser.add_argument(
        "--files",
        type=str,
        default="safe_requests.json,suspicious_requests.json,api_requests.json,edge_cases.json",
        help="Comma-separated list of case files.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "reports" / "false_positive_candidates.json",
        help="Output JSON path.",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    files = [item.strip() for item in args.files.split(",") if item.strip()]
    requests = _load_requests(args.cases_dir, files)
    results = _evaluate(requests)
    candidates = _false_positive_candidates(results)

    print("False Positive Candidate Export")
    print("===============================")
    print(f"Candidate count: {len(candidates)}")
    for item in candidates:
        print(
            "- {request_id}: {actual_action} {method} {path} rules={rules}".format(
                request_id=item["request_id"],
                actual_action=item["actual_action"],
                method=item["method"],
                path=item["path"],
                rules=",".join(item["triggered_rules"]) or "none",
            )
        )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(candidates, indent=2), encoding="utf-8")
    print(f"\nExport written to: {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
