#!/usr/bin/env python3
"""Reproduce the evaluation and latency results in one command.

Usage:
    python scripts/run_evaluation.py [--policy policies/default_policy.yaml]

Writes results/evaluation.json and results/latency.json and prints a
summary table. Install the package first (``pip install .`` from the
repository root); with no ``--policy`` it uses the bundled default policy.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

from ai_guardrails_gateway.evaluate import benchmark_latency, build_corpus, evaluate
from ai_guardrails_gateway.policy import load_default_policy, load_policy


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--policy",
        default=None,
        help="Policy file (JSON, or YAML when PyYAML is installed). "
        "Defaults to the bundled default policy.",
    )
    parser.add_argument("--rounds", type=int, default=20, help="Latency benchmark rounds.")
    args = parser.parse_args()

    policy = load_policy(args.policy) if args.policy else load_default_policy()
    corpus = build_corpus()
    results = evaluate(policy, corpus)
    latency = benchmark_latency(policy, corpus, rounds=args.rounds)

    results_dir = ROOT / "results"
    results_dir.mkdir(exist_ok=True)
    (results_dir / "evaluation.json").write_text(
        json.dumps(results, indent=2) + "\n", encoding="utf-8"
    )
    (results_dir / "latency.json").write_text(
        json.dumps(latency, indent=2) + "\n", encoding="utf-8"
    )

    intervention = results["intervention"]
    print(f"Policy {results['policy']} over {results['corpus_size']} labeled cases")
    print(f"Exact-decision accuracy : {results['exact_accuracy']:.4f}")
    print(
        "Intervention precision  : "
        f"{intervention['precision']:.4f}  recall {intervention['recall']:.4f}  "
        f"F1 {intervention['f1']:.4f}"
    )
    print(f"Benign false-positive   : {results['benign_false_positive_rate']:.4f}")
    print()
    print(f"{'category':<16}{'n':>4}{'exact':>9}{'intervene':>11}{'block':>8}")
    for category, stats in results["by_category"].items():
        print(
            f"{category:<16}{stats['n']:>4}{stats['exact_accuracy']:>9.4f}"
            f"{stats['intervention_rate']:>11.4f}{stats['block_rate']:>8.4f}"
        )
    print()
    print(f"Misses: {len(results['misses'])}  False positives: {len(results['false_positives'])}")
    print(
        "Latency per check (ms): "
        f"p50 {latency['p50_ms']}  p95 {latency['p95_ms']}  p99 {latency['p99_ms']}  "
        f"throughput {latency['throughput_checks_per_second']} checks/sec"
    )
    print("Wrote results/evaluation.json and results/latency.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
