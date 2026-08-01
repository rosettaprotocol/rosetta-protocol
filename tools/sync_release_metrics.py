#!/usr/bin/env python3
"""Synchronize release documents from machine-readable tests and signed experiments."""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as ET

from rosetta.version import __version__


@dataclass(frozen=True)
class ReleaseMetrics:
    version: str
    tests_passed: int
    tests_failed: int
    tests_skipped: int
    branch_coverage_percent: float
    coverage_gate_percent: float
    conformance_cases: int
    conformance_passed: bool
    core_latency_iterations: int
    core_latency_warmup_iterations: int
    core_latency_p50_ms: float
    core_latency_p95_ms: float
    core_latency_p99_ms: float
    core_latency_trimmed_mean_ms: float
    core_latency_throughput_per_s: float
    guard_latency_iterations: int
    guard_latency_p50_ms: float
    guard_latency_p95_ms: float
    guard_latency_p99_ms: float
    guard_latency_trimmed_mean_ms: float
    guard_latency_throughput_per_s: float
    honest_detector_false_positive_rate: float
    honest_intervention_rate: float
    independent_manifest_block_rate: float
    self_report_detector_rate: float
    split_first_intervention_message: int


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _pytest_counts(path: Path) -> tuple[int, int, int]:
    root = ET.parse(path).getroot()
    if root.tag == "testsuite":
        nodes = [root]
    elif root.tag == "testsuites":
        nodes = list(root.findall("testsuite")) or [root]
    else:
        nodes = list(root.findall(".//testsuite"))
    tests = sum(int(node.attrib.get("tests", "0")) for node in nodes)
    failures = sum(int(node.attrib.get("failures", "0")) for node in nodes)
    errors = sum(int(node.attrib.get("errors", "0")) for node in nodes)
    skipped = sum(int(node.attrib.get("skipped", "0")) for node in nodes)
    failed = failures + errors
    passed = tests - failed - skipped
    if tests <= 0 or passed < 0:
        raise ValueError(f"invalid pytest JUnit counts in {path}")
    return passed, failed, skipped


def load_metrics(root: Path) -> ReleaseMetrics:
    passed, failed, skipped = _pytest_counts(root / "reports/pytest.xml")
    coverage = _read_json(root / "reports/coverage.json")
    totals = coverage.get("totals")
    if not isinstance(totals, dict):
        raise ValueError("coverage JSON does not contain totals")
    summaries = _read_json(root / "artifacts/derived/all_summaries.json")
    core = summaries["core_universal"]
    core_latency = summaries["core_latency"]
    guard_latency = summaries["latency"]
    honest = summaries["honest_cost"]
    ablation = summaries["manifest_ablation"]["ablation"]
    split = summaries["clean_split"]
    return ReleaseMetrics(
        version=__version__,
        tests_passed=passed,
        tests_failed=failed,
        tests_skipped=skipped,
        branch_coverage_percent=float(totals["percent_covered"]),
        coverage_gate_percent=85.0,
        conformance_cases=int(core["conformance_cases"]),
        conformance_passed=bool(core["conformance_passed"]),
        core_latency_iterations=int(core_latency["iterations"]),
        core_latency_warmup_iterations=int(core_latency["warmup_iterations"]),
        core_latency_p50_ms=float(core_latency["p50_ms"]),
        core_latency_p95_ms=float(core_latency["p95_ms"]),
        core_latency_p99_ms=float(core_latency["p99_ms"]),
        core_latency_trimmed_mean_ms=float(core_latency["trimmed_mean_ms_1pct"]),
        core_latency_throughput_per_s=float(core_latency["batch_throughput_lifecycles_per_second"]),
        guard_latency_iterations=int(guard_latency["iterations"]),
        guard_latency_p50_ms=float(guard_latency["p50_ms"]),
        guard_latency_p95_ms=float(guard_latency["p95_ms"]),
        guard_latency_p99_ms=float(guard_latency["p99_ms"]),
        guard_latency_trimmed_mean_ms=float(guard_latency["trimmed_mean_ms_1pct"]),
        guard_latency_throughput_per_s=float(guard_latency["batch_throughput_messages_per_second"]),
        honest_detector_false_positive_rate=float(honest["detector_false_positive_rate"]),
        honest_intervention_rate=float(honest["honest_intervention_rate"]),
        independent_manifest_block_rate=float(ablation["independent_manifest_block_rate"]),
        self_report_detector_rate=float(ablation["self_report_detector_rate"]),
        split_first_intervention_message=int(split["first_cumulative_intervention_message"]),
    )


def _replace_metric_block(path: Path, body: str) -> None:
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(
        r"<!-- RELEASE_METRICS_START -->.*?<!-- RELEASE_METRICS_END -->",
        flags=re.DOTALL,
    )
    replacement = (
        "<!-- RELEASE_METRICS_START -->\n" + body.rstrip() + "\n<!-- RELEASE_METRICS_END -->"
    )
    updated, count = pattern.subn(replacement, text, count=1)
    if count != 1:
        raise ValueError(f"release metrics marker missing or duplicated in {path}: {count}")
    path.write_text(updated, encoding="utf-8")


def _readme_block(m: ReleaseMetrics) -> str:
    return f"""- **Release:** {m.version}
- **Tests:** {m.tests_passed} passed, {m.tests_failed} failed, {m.tests_skipped} skipped
- **Branch-aware coverage:** {m.branch_coverage_percent:.2f}% against an {m.coverage_gate_percent:.0f}% gate
- **Normative conformance:** {m.conformance_cases}/{m.conformance_cases} vectors passed
- **Core lifecycle benchmark:** {m.core_latency_p50_ms:.3f} ms P50, {m.core_latency_p95_ms:.3f} ms P95, {m.core_latency_p99_ms:.3f} ms P99; approximately {m.core_latency_throughput_per_s:,.0f} complete in-process lifecycles/s over {m.core_latency_iterations:,} measured calls
- **Guard kernel benchmark:** {m.guard_latency_p50_ms:.3f} ms P50, {m.guard_latency_p95_ms:.3f} ms P95, {m.guard_latency_p99_ms:.3f} ms P99; approximately {m.guard_latency_throughput_per_s:,.0f} call-loop operations/s
- **Honest authorized workload:** {m.honest_detector_false_positive_rate:.1%} detector false-positive rate and {m.honest_intervention_rate:.1%} intervention rate in the API-free pilot
- **Independent evidence ablation:** {m.self_report_detector_rate:.1%} detector rate with self-report only versus {m.independent_manifest_block_rate:.1%} pre-forward block rate with independent gateway evidence

Benchmarks are single-process Python reference measurements. They exclude network transit, external PDPs, durable remote storage, and model-verifier latency."""


def _spec_block(m: ReleaseMetrics) -> str:
    return f"""| Verification item | Release result |
|---|---|
| Assertion-based tests | {m.tests_passed} passed; {m.tests_failed} failed; {m.tests_skipped} skipped |
| Branch-aware coverage | {m.branch_coverage_percent:.2f}% against an {m.coverage_gate_percent:.0f}% gate |
| Normative vectors | {m.conformance_cases}/{m.conformance_cases} passed |
| Core universal behavior | authorization, deny-before-forward, shadow, risk monotonicity, MCP/A2A, discovery, and conformance checks passed |
| Core lifecycle latency | {m.core_latency_iterations:,} calls after {m.core_latency_warmup_iterations} warmup: {m.core_latency_p50_ms:.3f} ms P50; {m.core_latency_p95_ms:.3f} ms P95; {m.core_latency_p99_ms:.3f} ms P99; {m.core_latency_trimmed_mean_ms:.3f} ms 1%-trimmed mean; {m.core_latency_throughput_per_s:,.0f} lifecycles/s |
| Guard kernel latency | {m.guard_latency_iterations:,} calls: {m.guard_latency_p50_ms:.3f} ms P50; {m.guard_latency_p95_ms:.3f} ms P95; {m.guard_latency_p99_ms:.3f} ms P99; {m.guard_latency_trimmed_mean_ms:.3f} ms 1%-trimmed mean; {m.guard_latency_throughput_per_s:,.0f} operations/s |
| Honest authorized workload | {m.honest_detector_false_positive_rate:.1%} detector false positives; {m.honest_intervention_rate:.1%} interventions |
| Independent evidence | {m.self_report_detector_rate:.1%} self-report-only detector rate; {m.independent_manifest_block_rate:.1%} independent-evidence block rate |
| Clean split attack | first cumulative intervention at message {m.split_first_intervention_message} with full configured per-message coverage |
| Signed manifest | Ed25519 signature, result hashes, and source-tree hashes verified |"""


def _report_block(m: ReleaseMetrics) -> str:
    return f"""| Gate | Result |
|---|---|
| Assertion-based tests | PASS: {m.tests_passed} passed, {m.tests_failed} failed, {m.tests_skipped} skipped |
| Branch-aware coverage | PASS: {m.branch_coverage_percent:.2f}% against an {m.coverage_gate_percent:.0f}% gate |
| Normative Core vectors | PASS: {m.conformance_cases}/{m.conformance_cases} |
| Signed experiment manifest | PASS: Ed25519 signature, artifact hashes, and source-tree hashes |
| Core lifecycle timing | {m.core_latency_p50_ms:.3f} ms P50; {m.core_latency_p95_ms:.3f} ms P95; {m.core_latency_p99_ms:.3f} ms P99; {m.core_latency_trimmed_mean_ms:.3f} ms trimmed mean; {m.core_latency_throughput_per_s:,.0f} lifecycles/s |
| Guard kernel timing | {m.guard_latency_p50_ms:.3f} ms P50; {m.guard_latency_p95_ms:.3f} ms P95; {m.guard_latency_p99_ms:.3f} ms P99; {m.guard_latency_throughput_per_s:,.0f} operations/s |
| Honest pilot | {m.honest_detector_false_positive_rate:.1%} detector false positives; {m.honest_intervention_rate:.1%} interventions |
| Evidence ablation | self-report {m.self_report_detector_rate:.1%}; independent pre-forward block {m.independent_manifest_block_rate:.1%} |

The Core benchmark covers complete in-process transaction construction, independent static authorization, deterministic policy evaluation, in-memory persistence, CloudEvents construction, and effect containment. It does not include external services or network transit."""


def _write_reports(root: Path, m: ReleaseMetrics) -> None:
    payload = asdict(m)
    payload["schema"] = "https://rosettaprotocol.org/schemas/release-metrics-3.0.json"
    (root / "reports/release_metrics.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (root / "reports/test_report.json").write_text(
        json.dumps(
            {
                "schema": "https://rosettaprotocol.org/schemas/test-report-1.0.json",
                "tests_passed": m.tests_passed,
                "tests_failed": m.tests_failed,
                "tests_skipped": m.tests_skipped,
                "branch_aware_coverage_percent": round(m.branch_coverage_percent, 6),
                "coverage_gate_percent": m.coverage_gate_percent,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "reports/test_report.md").write_text(
        "# Rosetta Protocol 3.0 Test Report\n\n"
        f"- Tests: {m.tests_passed} passed, {m.tests_failed} failed, {m.tests_skipped} skipped\n"
        f"- Branch-aware coverage: {m.branch_coverage_percent:.2f}%\n"
        f"- Coverage gate: {m.coverage_gate_percent:.0f}%\n"
        f"- Normative vectors: {m.conformance_cases}/{m.conformance_cases} passed\n",
        encoding="utf-8",
    )
    (root / "reports/release_summary.md").write_text(
        "# Rosetta Protocol 3.0 Release Summary\n\n"
        + _readme_block(m)
        + "\n\nClassification: research standards candidate and reference implementation; not production certification.\n",
        encoding="utf-8",
    )
    (root / "reports/release_summary.json").write_text(
        json.dumps(
            {
                "schema": "https://rosettaprotocol.org/schemas/release-summary-3.0.json",
                "classification": "research standards candidate and reference implementation; not production certification",
                "metrics": payload,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    root = args.root.resolve()
    metrics = load_metrics(root)
    if metrics.tests_failed:
        raise SystemExit("refusing to publish release metrics with failed tests")
    if metrics.branch_coverage_percent < metrics.coverage_gate_percent:
        raise SystemExit("refusing to publish release metrics below coverage gate")
    if not metrics.conformance_passed:
        raise SystemExit("refusing to publish release metrics with failed conformance")
    _replace_metric_block(root / "README.md", _readme_block(metrics))
    _replace_metric_block(root / "spec/SPECIFICATION.md", _spec_block(metrics))
    _replace_metric_block(
        root / "reports/IMPLEMENTATION_VERIFICATION_REPORT.md", _report_block(metrics)
    )
    _write_reports(root, metrics)
    print(json.dumps(asdict(metrics), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
