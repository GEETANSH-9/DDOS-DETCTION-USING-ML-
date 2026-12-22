"""Phase 3c: put "attack type unseen" and "later in the day" side by side, without and with the UDP-lag relabel.

    python scripts/label_check_table.py [--off results/v2/label_check/off] [--on results/v2/label_check/on]

Writes ON/comparison.csv and ON/comparison.md. Rows: each attack type's detection rate (flows caught /
flows), plus all-attack recall and benign false alarms per run, for each model run in both directories.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd

RUNS = {"leave_one_attack_out": "Attack type unseen", "temporal": "Later in the day"}


def _families(det: pd.DataFrame, run: str) -> pd.DataFrame:
    d = det[(det["run"] == run) & ~det["group"].str.startswith("BENIGN")]
    if run == "leave_one_attack_out":
        d = d[d["group"] == d["split"]]                     # each family scored in the fold that held it out
    return d[["model", "feature_set", "group", "flows", "flagged", "share_flagged"]]


def _overall(summary: pd.DataFrame, det: pd.DataFrame, run: str) -> pd.DataFrame:
    s = summary[summary["run"] == run]
    rows = []
    for (model, fs), _g in s.groupby(["model", "feature_set"]):
        d = _families(det, run)
        d = d[(d["model"] == model) & (d["feature_set"] == fs)]
        b = det[(det["run"] == run) & (det["model"] == model) & (det["feature_set"] == fs)
                & (det["group"] == "BENIGN")]
        rows.append({"model": model, "feature_set": fs, "group": "all attacks", "flows": d["flows"].sum(),
                     "flagged": d["flagged"].sum(), "share_flagged": d["flagged"].sum() / d["flows"].sum()})
        if run == "leave_one_attack_out":                   # benign test set is the same in every fold: worst fold
            b = b.sort_values("share_flagged").tail(1)
        rows.append({"model": model, "feature_set": fs, "group": "benign flagged", "flows": b["flows"].sum(),
                     "flagged": b["flagged"].sum(), "share_flagged": b["flagged"].sum() / b["flows"].sum()})
    return pd.DataFrame(rows)


def compare(off_dir: str | Path, on_dir: str | Path) -> pd.DataFrame:
    parts = []
    for side, d in (("off", Path(off_dir)), ("on", Path(on_dir))):
        summary, det = pd.read_csv(d / "summary.csv"), pd.read_csv(d / "detection.csv")
        for run in RUNS:
            t = pd.concat([_families(det, run), _overall(summary, det, run)], ignore_index=True)
            t.insert(0, "run", run)
            t["side"] = side
            parts.append(t)
    long = pd.concat(parts, ignore_index=True)
    on_keys = set(map(tuple, long.loc[long["side"] == "on", ["model", "feature_set"]].drop_duplicates().to_numpy()))
    long = long[[(m, f) in on_keys for m, f in zip(long["model"], long["feature_set"], strict=True)]]
    wide = long.pivot_table(index=["run", "model", "feature_set", "group"], columns="side",
                            values=["flows", "flagged", "share_flagged"], aggfunc="first")
    wide.columns = [f"{v}_{s}" for v, s in wide.columns]
    return wide.reset_index()


def to_markdown(table: pd.DataFrame) -> str:
    out = ["# UDP-lag label check: without and with relabelling UDP-lag flows from 13:29:00 on as Syn\n",
           "Detection rate at the 0.1% false-alarm budget (flows caught / flows). \"off\" is the default labels"
           " (configs/label_check_off.toml), \"on\" the relabelled ones (configs/label_check.toml).\n"]

    def cell(share, flagged, flows):
        if pd.isna(flows):
            return "-"
        return f"{share * 100:.1f}% ({int(flagged):,} / {int(flows):,})"

    for run, title in RUNS.items():
        for (model, fs), g in table[table["run"] == run].groupby(["model", "feature_set"]):
            out.append(f"## {title}: {model}, {fs}\n")
            out.append("| | off | on |\n| --- | ---: | ---: |")
            order = sorted(g["group"], key=lambda x: (x in ("all attacks", "benign flagged"), x))
            for grp in order:
                r = g[g["group"] == grp].iloc[0]
                out.append(f"| {grp} | {cell(r.share_flagged_off, r.flagged_off, r.flows_off)} | "
                           f"{cell(r.share_flagged_on, r.flagged_on, r.flows_on)} |")
            out.append("")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--off", default="results/v2/label_check/off", type=Path)
    ap.add_argument("--on", default="results/v2/label_check/on", type=Path)
    a = ap.parse_args(argv)
    t = compare(a.off, a.on)
    t.to_csv(a.on / "comparison.csv", index=False)
    (a.on / "comparison.md").write_text(to_markdown(t))
    print(f"wrote {a.on / 'comparison.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
