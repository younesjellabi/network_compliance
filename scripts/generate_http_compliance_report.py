#!/usr/bin/env python3
"""
Generate a CSV report detailing HTTP compliance for network devices.

The script scans backup files, parses HTTP directives using TextFSM, and checks
them against reusable compliance rule sets. It defaults to CUAC switches in the
France campus but can target any folder or device filter.
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from network_compliance.parsers import HttpServicesParser
from network_compliance.rules import RULESETS


def evaluate_device(
    path: Path,
    parser: HttpServicesParser,
    evaluator: Callable[[List[Tuple[str, bool]]], Dict[str, object]],
) -> Dict[str, object]:
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        parsed_commands = parser.parse(handle.read())
    return evaluator(parsed_commands)


def iter_device_files(root: Path, name_filter: str | None) -> Iterable[Path]:
    """
    Yield configuration files under ``root`` optionally filtered by substring.
    """
    if not root.exists():
        raise FileNotFoundError(f"Configuration root not found: {root}")

    filter_lower = name_filter.lower() if name_filter else None

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if filter_lower and filter_lower not in path.name.lower():
            continue
        yield path


def generate_report(
    config_root: Path,
    parser: HttpServicesParser,
    evaluator: Callable[[List[Tuple[str, bool]]], Dict[str, object]],
    output_path: Path,
    name_filter: str | None,
) -> int:
    devices = list(iter_device_files(config_root, name_filter))

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(
            (
                "device",
                "overall_compliance",
                "http_compliance",
                "https_compliance",
                "http_server_enabled",
                "http_active_session_none",
                "https_disabled",
                "http_missing",
                "https_missing",
            )
        )

        for device_path in devices:
            result = evaluate_device(device_path, parser, evaluator)
            writer.writerow(
                (
                    str(device_path.relative_to(config_root)),
                    "compliant" if result["overall_compliant"] else "non-compliant",
                    "compliant" if result["http_compliant"] else "non-compliant",
                    "compliant" if result["https_compliant"] else "non-compliant",
                    "yes" if result["http_server_enabled"] else "no",
                    "yes" if result["http_active_session_none"] else "no",
                    "yes" if result["https_disabled"] else "no",
                    "; ".join(result["http_missing"]),
                    "; ".join(result["https_missing"]),
                )
            )
    return len(devices)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--config-root",
        type=Path,
        default=Path("campus") / "france",
        help="Root folder containing configuration backups to analyse.",
    )
    parser.add_argument(
        "--device-filter",
        type=str,
        default="cuac",
        help="Case-insensitive substring filter for device filenames (omit to analyse all files).",
    )
    parser.add_argument(
        "--all-devices",
        action="store_true",
        help="Analyse every configuration file regardless of filename.",
    )
    parser.add_argument(
        "--ruleset",
        choices=sorted(RULESETS.keys()),
        default="http-services",
        help="Compliance rule set to evaluate.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("reports") / "http_compliance_report.csv",
        help="Destination CSV path for the compliance report.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    evaluator = RULESETS[args.ruleset]
    parser = HttpServicesParser()

    if args.all_devices:
        name_filter = None
    else:
        name_filter = args.device_filter or None
    processed = generate_report(
        config_root=args.config_root,
        parser=parser,
        evaluator=evaluator,
        output_path=args.output,
        name_filter=name_filter,
    )

    print(
        f"Processed {processed} device configuration files from {args.config_root.resolve()}."
    )
    print(f"Rule set: {args.ruleset}")
    print(f"Report written to {args.output.resolve()}.")


if __name__ == "__main__":
    main()
