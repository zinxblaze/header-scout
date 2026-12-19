from __future__ import annotations

import argparse
import json
import sys
from . import __version__
from .audit import HeaderScoutError, inspect_url


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="header-scout",
        description="Inspect an HTTP response, redirect chain, and common security headers.",
        epilog="Example: header-scout https://example.com",
    )
    parser.add_argument("url", help="HTTP or HTTPS URL (https:// is assumed when omitted)")
    parser.add_argument("--timeout", type=float, default=8, help="Request timeout in seconds (1-30; default: 8)")
    parser.add_argument("--json", action="store_true", help="Print the full machine-readable report as JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        report = inspect_url(args.url, args.timeout)
    except HeaderScoutError as exc:
        print(f"header-scout: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"Requested: {report['requestedUrl']}")
        print(f"Final:     {report['finalUrl']}")
        print(f"HTTP:      {report['status']}")
        if report["redirects"]:
            print("\nRedirects:")
            for hop in report["redirects"]:
                print(f"  {hop['status']}  {hop['from']} -> {hop['to']}")
        print("\nHeader checks:")
        for item in report["findings"]:
            print(f"  {item['severity'].upper():7} {item['header']}: {item['message']}")
        print(f"\n{report['passes']} pass(es), {report['warnings']} warning(s).")
        print("Note: header presence is not a full security assessment.")
    return 1 if report["warnings"] else 0


if __name__ == "__main__":
    sys.exit(main())
