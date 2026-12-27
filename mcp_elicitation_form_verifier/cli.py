"""CLI entrypoint for mcp-elicitation-form-verifier."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import ElicitationError, verify_elicitation_request


def _demo_payloads() -> List[Dict[str, Any]]:
    return [
        {
            "mode": "form",
            "message": "Select deployment target",
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "environment": {"type": "string", "enum": ["staging", "prod"], "default": "staging"},
                    "notify_email": {"type": "string", "format": "email"},
                },
                "required": ["environment", "notify_email"],
            },
        },
        {
            "mode": "url",
            "elicitationId": "oauth-42",
            "message": "Complete OAuth consent",
            "url": "http://169.254.169.254/latest/meta-data/?next=//evil.example",
        },
    ]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-elicitation-form-verifier",
        description="Verify MCP elicitation/create schemas and URL-mode safety policies.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in form and URL-mode verification demo")
    parser.add_argument("--input", type=str, help="Path to JSON file containing an elicitation/create request")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        reports = [verify_elicitation_request(p).to_dict() for p in _demo_payloads()]
        if args.json or True:
            print(json.dumps({"demo": True, "reports": reports}, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        report = verify_elicitation_request(payload)
    except (OSError, json.JSONDecodeError, ElicitationError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"mode={report.mode} valid={report.valid} findings={len(report.findings)}")
        for finding in report.findings:
            print(f"[{finding.severity}] {finding.code} ({finding.field}): {finding.message}")
    return 0 if report.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
