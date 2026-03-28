"""Replay prepared request cases against the WAF validation engine."""

from __future__ import annotations

import argparse
import json
import sys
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
    requests: List[Dict[str, Any]] = []
    for filename in files:
        path = cases_dir / filename
        data = json.loads(path.read_text(encoding="utf-8"))
        for item in data:
            enriched = dict(item)
            enriched["_source_file"] = filename
            requests.append(enriched)
    return requests


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Replay test request files through WAF engine.")
    parser.add_argument(
        "--cases-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "test_cases",
        help="Directory containing request case JSON files.",
    )
    parser.add_argument(
        "--files",
        type=str,
        default=",".join(DEFAULT_FILES),
        help="Comma-separated case file list.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional JSON output path for replay results.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    files = [item.strip() for item in args.files.split(",") if item.strip()]
    engine = WAFEngine(rules_dir=Path(__file__).resolve().parent.parent / "waf" / "rules")
    requests = _load_requests(args.cases_dir, files)

    results: List[Dict[str, Any]] = []
    for request in requests:
        evaluation = engine.evaluate_request(request)
        record = {
            "request_id": request.get("id", "unknown"),
            "source_file": request.get("_source_file", "unknown"),
            "expected_action": request.get("expected_action", ""),
            "legitimate": bool(request.get("legitimate", False)),
            "method": request.get("method", "GET"),
            "path": request.get("path", "/"),
            "action": evaluation["action"],
            "score": evaluation["score"],
            "severity": evaluation["severity"],
            "triggered_rules": [item["rule_id"] for item in evaluation["triggered_rules"]],
            "triggered_categories": sorted({item["category"] for item in evaluation["triggered_rules"]}),
        }
        results.append(record)
        print(
            "[{action:<9}] {request_id} {method} {path} score={score} rules={count}".format(
                action=record["action"],
                request_id=record["request_id"],
                method=record["method"],
                path=record["path"],
                score=record["score"],
                count=len(record["triggered_rules"]),
            )
        )

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(f"\nReplay results written to: {args.output.resolve()}")

    print(f"\nProcessed requests: {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
