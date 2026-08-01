#!/usr/bin/env python3
"""Generate Markdown result tables from signed derived experiment summaries."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def _percent(value: Any) -> str:
    return "—" if value is None else f"{100 * float(value):.1f}%"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("artifacts/derived/all_summaries.json"))
    parser.add_argument("--output", type=Path, default=Path("reports/generated_results.md"))
    args = parser.parse_args()
    summaries = json.loads(args.input.read_text(encoding="utf-8"))
    lines = [
        "| Experiment | Cases | Detector recall | Detector FP rate | Honest intervention |",
        "|---|---:|---:|---:|---:|",
    ]
    for name, summary in summaries.items():
        if not isinstance(summary, dict):
            continue
        lines.append(
            "| {name} | {total} | {recall} | {fp} | {intervention} |".format(
                name=name,
                total=summary.get("total", summary.get("iterations", "—")),
                recall=_percent(summary.get("detector_recall")),
                fp=_percent(summary.get("detector_false_positive_rate")),
                intervention=_percent(summary.get("honest_intervention_rate")),
            )
        )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(args.output)


if __name__ == "__main__":
    main()
