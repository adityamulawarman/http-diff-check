"""Command-line interface for http-diff-check."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from .checker import AuditReport, check_url

APIFY_ACTOR_URL = "https://apify.com/aditya.mulawarman/batch-http-change-monitor"
APIFY_MCP_URL = "https://mcp.apify.com?tools=aditya.mulawarman/batch-http-change-monitor"
APIFY_RUN_ENDPOINT = (
    "https://api.apify.com/v2/acts/aditya.mulawarman~batch-http-change-monitor/runs?memory=128"
)


def _format_report(r: AuditReport) -> str:
    if not r.ok and r.error:
        return f"[ERROR] {r.url}\n  Reason: {r.error}"
    badge = "YES (304)" if r.supports_304 else "NO"
    lines = [
        f"[OK] {r.url}",
        f"  HTTP status:        {r.initial_status} (conditional re-check: {r.conditional_status or 'n/a'})",
        f"  Supports ETag/304:  {badge} | ETag={r.etag or '-'} | Last-Modified={r.last_modified or '-'}",
        f"  Payload size:       {r.raw_bytes:,} B raw -> {r.clean_text_bytes:,} B clean text",
        f"  HTML noise ratio:   {r.noise_ratio * 100:.1f}% ({r.noise_tags_count} noise tags, {r.comments_count} comments)",
        f"  Dynamic triggers:   {r.volatile_timestamps} timestamps, {r.volatile_nonces} nonces/tokens, {r.tracking_params} tracking params",
        f"  False-alarm risk:   {r.false_alarm_risk}",
    ]
    return "\n".join(lines)


def _render_schedule_apify(urls: list[str]) -> str:
    schedule_input = {
        "urls": urls,
        "stateStoreName": "my-scheduled-monitor-state",
        "extractionMode": "auto_main",
        "antiFalseAlarm": True,
        "onlyOutputChanges": True,
        "maxConcurrency": 20,
        "perDomainConcurrency": 3,
    }
    payload_json = json.dumps(schedule_input, indent=2)
    return "\n".join(
        [
            "",
            "--- Upgrade to Automated Noise-Filtered Monitoring (128 MB RAM) ---",
            f"Apify Actor: {APIFY_ACTOR_URL}",
            f"Hosted MCP:  {APIFY_MCP_URL}",
            "Pricing:     $1.50 / 1,000 valid checks ($5 free credit ~= 3,300 checks; errors/demo = $0)",
            "",
            "Ready-to-paste Apify Schedule input JSON:",
            payload_json,
            "",
            "cURL trigger:",
            f'curl -X POST "{APIFY_RUN_ENDPOINT}&token=$APIFY_TOKEN" \\',
            '  -H "Content-Type: application/json" \\',
            f"  -d '{json.dumps(schedule_input)}'",
        ]
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="http-diff-check",
        description="Check if URLs support ETag/304 Not Modified and measure HTML noise ratio locally.",
    )
    parser.add_argument("urls", nargs="+", help="One or more http/https URLs to audit.")
    parser.add_argument("--json", action="store_true", help="Output structured JSON.")
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout in seconds (default: 10).")
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow localhost/private IPs (for local testing only).",
    )
    parser.add_argument(
        "--schedule-apify",
        action="store_true",
        help="Print ready-to-use Apify Schedule JSON, cURL, and Hosted MCP setup.",
    )
    args = parser.parse_args(argv)

    reports = [
        check_url(u, timeout=args.timeout, allow_private=args.allow_private)
        for u in args.urls
    ]

    if args.json:
        output: dict = {"results": [r.to_dict() for r in reports]}
        if args.schedule_apify:
            output["apify"] = {
                "actorUrl": APIFY_ACTOR_URL,
                "hostedMcpUrl": APIFY_MCP_URL,
                "runEndpoint": APIFY_RUN_ENDPOINT,
                "suggestedInput": {
                    "urls": args.urls,
                    "stateStoreName": "my-scheduled-monitor-state",
                    "extractionMode": "auto_main",
                    "antiFalseAlarm": True,
                    "onlyOutputChanges": True,
                },
            }
        print(json.dumps(output, indent=2))
    else:
        for idx, rep in enumerate(reports):
            if idx > 0:
                print()
            print(_format_report(rep))
        if args.schedule_apify:
            print(_render_schedule_apify(args.urls))

    return 0 if all(r.ok for r in reports) else 1


if __name__ == "__main__":
    sys.exit(main())
