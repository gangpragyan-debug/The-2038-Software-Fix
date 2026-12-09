# y2038/__main__.py
"""CLI entry point for Y2038 64-bit conversions, wrap recovery, and scanning."""

from __future__ import annotations

import argparse
import json
import sys

from .scanner import scan_path
from .time64 import (
    CivilDateTime,
    from_unix64,
    is_y2038_safe_int32,
    recover_wrapped_int32,
    to_unix64,
)


def _cmd_convert(args: argparse.Namespace) -> int:
    value = args.value
    try:
        epoch = int(value, 10)
        dt = from_unix64(epoch)
        payload = {
            "unix64": epoch,
            "iso8601_utc": dt.to_iso8601(),
            "int32_safe": is_y2038_safe_int32(epoch),
        }
    except ValueError:
        dt = CivilDateTime.from_iso8601(value)
        epoch = to_unix64(dt)
        payload = {
            "unix64": epoch,
            "iso8601_utc": dt.to_iso8601(),
            "int32_safe": is_y2038_safe_int32(epoch),
        }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_recover(args: argparse.Namespace) -> int:
    recovered = recover_wrapped_int32(args.signed32, min_valid_epoch=args.min_epoch)
    dt = from_unix64(recovered)
    print(
        json.dumps(
            {
                "wrapped_int32": args.signed32,
                "recovered_unix64": recovered,
                "iso8601_utc": dt.to_iso8601(),
            },
            indent=2,
        )
    )
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    findings = scan_path(args.path)
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "file": f.file,
                        "line": f.line,
                        "rule_id": f.rule_id,
                        "severity": f.severity,
                        "snippet": f.snippet,
                        "message": f.message,
                        "remediation": f.remediation,
                    }
                    for f in findings
                ],
                indent=2,
            )
        )
    else:
        for f in findings:
            print(f"[{f.severity.upper()}] {f.file}:{f.line} {f.rule_id} - {f.message}")
            print(f"  snippet: {f.snippet}")
            print(f"  fix:     {f.remediation}")
        print(f"Total findings: {len(findings)}")
    return 1 if findings and args.fail_on_findings else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="y2038",
        description="Y2038 64-bit epoch utility and static hazard scanner.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_conv = sub.add_parser("convert", help="Convert between 64-bit Unix seconds and UTC ISO-8601.")
    p_conv.add_argument("value", help="Integer epoch seconds or ISO-8601 UTC string.")
    p_conv.set_defaults(func=_cmd_convert)

    p_rec = sub.add_parser("recover", help="Recover 64-bit epoch from a wrapped signed 32-bit int.")
    p_rec.add_argument("signed32", type=int, help="Signed 32-bit wrapped epoch value.")
    p_rec.add_argument("--min-epoch", type=int, default=0, help="Minimum expected valid epoch.")
    p_rec.set_defaults(func=_cmd_recover)

    p_scan = sub.add_parser("scan", help="Scan files or directories for Y2038 hazards.")
    p_scan.add_argument("path", help="File or directory path to scan.")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON findings.")
    p_scan.add_argument("--fail-on-findings", action="store_true", help="Exit 1 if hazards are found.")
    p_scan.set_defaults(func=_cmd_scan)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
