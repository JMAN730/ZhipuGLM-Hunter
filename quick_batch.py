#!/usr/bin/env python3
"""Run a small ZhipuGLM Hunter scan."""

from __future__ import annotations

import argparse

from scanner_engine import BUILTIN_QUERIES, ScannerEngine


def _print_summary(results: list[dict], label: str):
    valid = [result for result in results if result.get("valid")]
    print(f"{label} complete. Candidates: {len(results)} | Live keys: {len(valid)}")


def main():
    parser = argparse.ArgumentParser(description="Run a small ZhipuGLM Hunter scan.")
    parser.add_argument(
        "--no-balance",
        action="store_true",
        help="Liveness check only (/models); skip Coding Plan quota inspection.",
    )
    parser.add_argument(
        "--write-raw-keys",
        action="store_true",
        help="Write full keys to JSON/CSV/Markdown exports (default: redacted). Also via ZHIPU_WRITE_RAW_KEYS=1.",
    )
    args = parser.parse_args()

    queries = BUILTIN_QUERIES[:12]
    engine = ScannerEngine(
        concurrency=6,
        timeout=20,
        search_delay=4.0,
        scan_pages=1,
        max_duration=15 * 60,
        output_dir="results",
        check_balance=not args.no_balance,
        write_raw_keys=args.write_raw_keys or None,
    )
    results = engine.run(queries)
    _print_summary(results, "Quick scan")


if __name__ == "__main__":
    main()
