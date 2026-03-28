"""Run full validation set and summarize AppSec/WAF outcomes."""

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

from waf.engine import WAFEngine

DEFAULT_FILES = [
    "safe_requests.json",
    "suspicious_requests.json",
    "api_requests.json",
    "edge_cases.json",
]


def _load_requests(cases_dir: Path, files: List[str]) -> List[Dict[str, Any]]:
    dataset: List[Dict[str, Any]] = []
    for filename in files:
        data = json.loads((cases_dir / filename).read_text(encoding="utf-8"))
        for item in data:
            enriched = dict(item)
            enriched["_source_file"] = filename
            dataset.append(enriched)
    return dataset


def _evaluate(requests: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    engine = WAFEngine(rules_dir=Path(__file__).resolve().parent.parent / "waf" / "rules")
    results: List[Dict[str, Any]] = []
    for request in requests:
        evaluation = engine.evaluate_request(request)
        results.append(
            {
                "request_id": request.get("id"),
                "source_file": request.get("_source_file"),
                "method": request.get("method"),
                "path": request.get("path"),
                "expected_action": request.get("expected_action"),
                "legitimate": bool(request.get("legitimate", False)),
                "actual_action": evaluation["action"],
                "score": evaluation["score"],
                "severity": evaluation["severity"],
                "triggered_rules": evaluation["triggered_rules"],
            }
        )
    return results


def _summarize(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    action_counts = Counter(item["actual_action"] for item in results)
    expected_mismatch = sum(1 for item in results if item.get("expected_action") != item["actual_action"])
    false_positives = [
        item for item in results if item.get("expected_action") == "ALLOW" and item["actual_action"] != "ALLOW"
    ]
    false_negatives = [
        item
        for item in results
        if item.get("expected_action") in {"BLOCK", "CHALLENGE"} and item["actual_action"] in {"ALLOW", "LOG_ONLY"}
    ]
    ambiguous_cases = [item for item in results if item["actual_action"] in {"LOG_ONLY", "CHALLENGE"}]

    return {
        "total_requests": len(results),
        "action_counts": dict(sorted(action_counts.items())),
        "expected_mismatch_count": expected_mismatch,
        "false_positive_count": len(false_positives),
        "false_negative_count": len(false_negatives),
        "ambiguous_count": len(ambiguous_cases),
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "ambiguous_cases": ambiguous_cases,
        "results": results,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run WAF validation across all test case files.")
    parser.add_argument(
        "--cases-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "test_cases",
        help="Path to request case directory.",
    )
    parser.add_argument(
        "--files",
        type=str,
        default=",".join(DEFAULT_FILES),
        help="Comma-separated list of case files.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "reports" / "validation_results.json",
        help="Output JSON summary path.",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    files = [item.strip() for item in args.files.split(",") if item.strip()]
    requests = _load_requests(args.cases_dir, files)
    results = _evaluate(requests)
    summary = _summarize(results)

    print("AppSec Validation Summary")
    print("=========================")
    print(f"Total requests      : {summary['total_requests']}")
    print(f"ALLOW               : {summary['action_counts'].get('ALLOW', 0)}")
    print(f"LOG_ONLY            : {summary['action_counts'].get('LOG_ONLY', 0)}")
    print(f"CHALLENGE           : {summary['action_counts'].get('CHALLENGE', 0)}")
    print(f"BLOCK               : {summary['action_counts'].get('BLOCK', 0)}")
    print(f"Expected mismatches : {summary['expected_mismatch_count']}")
    print(f"False positives     : {summary['false_positive_count']}")
    print(f"False negatives     : {summary['false_negative_count']}")
    print(f"Ambiguous cases     : {summary['ambiguous_count']}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\nValidation results written to: {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
