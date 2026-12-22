"""Compare two evaluation runs row by row (Phase 1: the published results against a re-run on another machine).

    python scripts/compare_eval.py results/v2/evaluation results/v2/reproduce_macos/evaluation \
        --out results/v2/reproduce_macos

Writes OUT/comparison.csv (every row, both values and the difference) and OUT/comparison.md (counts of
identical rows, the largest differences, and every row that differs by more than --tolerance, default 0.5
percentage points), with both runs' environments.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

KEYS = ["run", "split", "model", "feature_set"]
METRICS = ["attack_recall", "benign_fpr", "roc_auc"]


def compare(a_dir: Path, b_dir: Path) -> pd.DataFrame:
    a, b = pd.read_csv(a_dir / "summary.csv"), pd.read_csv(b_dir / "summary.csv")
    m = a[KEYS + METRICS].merge(b[KEYS + METRICS], on=KEYS, how="outer", suffixes=("_a", "_b"), indicator=True)
    for c in METRICS:
        m[f"{c}_diff"] = m[f"{c}_b"] - m[f"{c}_a"]
    return m


def to_markdown(m: pd.DataFrame, a_dir: Path, b_dir: Path, tolerance: float) -> str:
    env = {d: json.loads((d / "run_info.json").read_text()).get("environment", {}) for d in (a_dir, b_dir)}
    lines = [f"# Evaluation re-run: `{b_dir}` against `{a_dir}`\n",
             "| | A (published) | B (re-run) |", "| --- | --- | --- |"]
    for k in sorted(set(env[a_dir]) | set(env[b_dir])):
        lines.append(f"| {k} | {env[a_dir].get(k, '-')} | {env[b_dir].get(k, '-')} |")
    both = m[m["_merge"] == "both"]
    lines += ["", f"Rows in A: {int((m['_merge'] != 'right_only').sum())}; rows in B: "
              f"{int((m['_merge'] != 'left_only').sum())}; rows in both: {len(both)}.", "",
              "| metric | rows identical | largest absolute difference | rows differing by more than "
              f"{tolerance * 100:g} points |", "| --- | ---: | ---: | ---: |"]
    for c in METRICS:
        d = both[f"{c}_diff"].abs()
        lines.append(f"| {c} | {int((d == 0).sum())} of {len(both)} | {d.max() * 100:.2f} points | "
                     f"{int((d > tolerance).sum())} |")
    diff = both[(both[[f"{c}_diff" for c in METRICS]].abs() > 0).any(axis=1)]
    lines += ["", "## Rows that differ\n",
              "| run | split | model | features | attack_recall A | B | benign_fpr A | B |",
              "| --- | --- | --- | --- | ---: | ---: | ---: | ---: |"]
    for r in diff.itertuples():
        lines.append(f"| {r.run} | {r.split} | {r.model} | {r.feature_set} | {r.attack_recall_a * 100:.2f}% | "
                     f"{r.attack_recall_b * 100:.2f}% | {r.benign_fpr_a * 100:.4f}% | {r.benign_fpr_b * 100:.4f}% |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("a", type=Path)
    ap.add_argument("b", type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--tolerance", type=float, default=0.005)
    args = ap.parse_args(argv)
    m = compare(args.a, args.b)
    args.out.mkdir(parents=True, exist_ok=True)
    m.to_csv(args.out / "comparison.csv", index=False)
    (args.out / "comparison.md").write_text(to_markdown(m, args.a, args.b, args.tolerance))
    print(f"wrote {args.out / 'comparison.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
