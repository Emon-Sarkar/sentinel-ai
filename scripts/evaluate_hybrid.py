"""Evaluate the FULL hybrid engine (ML + rules + obfuscation fusion) on data/test.csv.

The published models/evaluation_metrics.json covers the ML classifier alone
at a 0.50 threshold. This script measures the system that is actually
deployed, under both decision policies:

- BLOCK-only:       positive = MALICIOUS (BLOCK); SUSPICIOUS counts negative.
- FLAG-or-BLOCK:    positive = SUSPICIOUS or MALICIOUS.

Usage:  python scripts/evaluate_hybrid.py [--csv data/test.csv] [--json out.json]

It only prints (and optionally writes) its own clearly-labelled hybrid
metrics; it never overwrites models/evaluation_metrics.json.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.detection_engine import SentinelDetectionEngine


def _metrics(tp: int, fp: int, tn: int, fn: int) -> dict:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": round((tp + tn) / max(tp + fp + tn + fn, 1), 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fp / max(fp + tn, 1), 4),
        "false_negative_rate": round(fn / max(fn + tp, 1), 4),
    }


def evaluate(csv_path: Path) -> dict:
    engine = SentinelDetectionEngine()
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8")))
    counts = {"SAFE": 0, "SUSPICIOUS": 0, "MALICIOUS": 0}
    block = dict(tp=0, fp=0, tn=0, fn=0)
    flag = dict(tp=0, fp=0, tn=0, fn=0)
    latencies = []
    for row in rows:
        result = engine.analyze(row["text"], log_event=False)
        counts[result.classification] += 1
        latencies.append(result.latency_ms)
        actual_malicious = int(row["label"]) == 1
        for tally, predicted in (
            (block, result.classification == "MALICIOUS"),
            (flag, result.classification in ("SUSPICIOUS", "MALICIOUS")),
        ):
            if predicted and actual_malicious:
                tally["tp"] += 1
            elif predicted:
                tally["fp"] += 1
            elif actual_malicious:
                tally["fn"] += 1
            else:
                tally["tn"] += 1
    latencies.sort()
    return {
        "evaluation": "hybrid engine (ML + rules + obfuscation fusion), full pipeline",
        "dataset": str(csv_path),
        "samples": len(rows),
        "classification_distribution": counts,
        "block_only": _metrics(**block),
        "flag_or_block": _metrics(**flag),
        "mean_latency_ms": round(sum(latencies) / max(len(latencies), 1), 3),
        "p95_latency_ms": round(latencies[int(0.95 * (len(latencies) - 1))], 3) if latencies else 0.0,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, default=Path("data/test.csv"))
    parser.add_argument("--json", type=Path, default=None, help="Optional path to write hybrid metrics JSON")
    args = parser.parse_args()
    summary = evaluate(args.csv)
    print(json.dumps(summary, indent=2))
    if args.json:
        args.json.write_text(json.dumps(summary, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
