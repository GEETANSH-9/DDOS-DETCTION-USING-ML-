"""Markdown tables and figures from `ddos-detect evaluate` results."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

INK, INK2, GRID, AXIS, SURFACE = "#191919", "#666666", "#e7e7e7", "#c2c2c2", "#ffffff"
LIGHT_BLUE, DARK_BLUE = "#84b9f3", "#1b64be"          # one hue, two steps (validated as an ordinal pair)
PRIMARY = ("hgb", "behavioural")
PROTOCOL_NAMES = {"random_split": "Random split (v1's method)", "leave_one_attack_out": "Attack type unseen",
                  "temporal": "Later in the day", "v1_files": "v1's four files"}


def _pct(x: float, digits: int = 1) -> str:
    return "n/a" if pd.isna(x) else f"{100 * x:.{digits}f}%"


def headline_table(summary: pd.DataFrame) -> str:
    """One row per run x model x feature set; leave-one-attack-out folds are pooled."""
    rows = []
    for (run, model, fs), g in summary.groupby(["run", "model", "feature_set"], sort=False):
        flagged = (g["attack_recall"] * (g["n_test"] - g["benign_test"])).sum()
        attacks = (g["n_test"] - g["benign_test"]).sum()
        rows.append({
            "Evaluation": PROTOCOL_NAMES.get(run, run), "Model": model, "Features": fs,
            "Attack flows caught": _pct(flagged / attacks),
            "Worst attack type": (f"{g.loc[g['worst_family_recall'].idxmin(), 'worst_family']} "
                                  f"{_pct(g['worst_family_recall'].min())}"),
            "Benign flagged": (f"{int(g['benign_flagged'].sum())} of {int(g['benign_test'].sum()):,}" if len(g) == 1
                               else f"{int(g['benign_flagged'].min())}-{int(g['benign_flagged'].max())} of "
                                    f"{int(g['benign_test'].iloc[0]):,} per fold"),
            "ROC-AUC": f"{g['roc_auc'].mean():.4f}",
        })
    return pd.DataFrame(rows).to_markdown(index=False)


def family_table(detection: pd.DataFrame, model: str = PRIMARY[0], fs: str = PRIMARY[1]) -> pd.DataFrame:
    d = detection[(detection["model"] == model) & (detection["feature_set"] == fs)]
    d = d[~d["group"].str.startswith("BENIGN")]
    out = {}
    for run in ("random_split", "leave_one_attack_out", "temporal", "v1_files"):
        r = d[d["run"] == run]
        if run == "leave_one_attack_out":
            r = r[r["group"] == r["split"]]                  # each family scored in the fold that held it out
        out[PROTOCOL_NAMES[run]] = r.groupby("group")["share_flagged"].first()
    return pd.DataFrame(out)


def dumbbell(fam: pd.DataFrame, path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    a, b = PROTOCOL_NAMES["random_split"], PROTOCOL_NAMES["leave_one_attack_out"]
    f = fam[[a, b]].dropna().sort_values(b)
    fig, ax = plt.subplots(figsize=(7.2, 4.6), dpi=200)
    fig.patch.set_facecolor(SURFACE)
    y = range(len(f))
    ax.hlines(list(y), f[b] * 100, f[a] * 100, color=AXIS, lw=2, zorder=1)
    ax.scatter(f[a] * 100, y, s=64, color=LIGHT_BLUE, edgecolor=SURFACE, linewidth=2, zorder=2, label=a)
    ax.scatter(f[b] * 100, y, s=64, color=DARK_BLUE, edgecolor=SURFACE, linewidth=2, zorder=3, label=b)
    for i, (_name, row) in enumerate(f.iterrows()):
        if row[b] >= 0.9:
            continue
        if row[a] <= row[b]:                                  # other dot on the left: label to the right
            pos, ha = (8, -3), "left"
        elif row[b] > 0.12:                                   # other dot on the right: label to the left
            pos, ha = (-8, -3), "right"
        else:                                                 # no room on the left: label above
            pos, ha = (0, 7), "center"
        ax.annotate(f"{100 * row[b]:.1f}%", (row[b] * 100, i), xytext=pos, textcoords="offset points",
                    fontsize=8, color=INK, ha=ha)
    ax.set_yticks(list(y), f.index, fontsize=9, color=INK)
    ax.set_xlim(-2, 102)
    ax.set_xlabel("Attack flows flagged (%)", fontsize=9, color=INK2)
    ax.tick_params(axis="x", colors=INK2, labelsize=8)
    ax.tick_params(axis="y", length=0)
    ax.grid(axis="x", color=GRID, lw=1)
    ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(AXIS)
    ax.set_title("Attack flows flagged at a 0.1% benign false-alarm budget, per attack type",
                 fontsize=10.5, color=INK, loc="left", pad=22)
    ax.text(0, 1.02, "Gradient boosting on 59 behavioural features; CIC-DDoS2019 day 01-12", transform=ax.transAxes,
            fontsize=8.5, color=INK2)
    ax.legend(loc="lower right", fontsize=8, frameon=False, labelcolor=INK2)
    fig.text(0.01, 0.01, "Threshold set on validation benign flows. Unseen: that attack type was absent from training.",
             fontsize=7.5, color=INK2)
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)


def identical_bars(profile: dict, path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    s = pd.Series(profile["attack_flows_identical_to_a_benign_flow"]).sort_values()
    fig, ax = plt.subplots(figsize=(7.2, 4.0), dpi=200)
    fig.patch.set_facecolor(SURFACE)
    ax.barh(s.index, s.values * 100, height=0.55, color=DARK_BLUE)
    for i, v in enumerate(s.values):
        if v >= 0.05:
            ax.annotate(f"{100 * v:.1f}%", (v * 100, i), xytext=(5, -3), textcoords="offset points", fontsize=8,
                        color=INK)
    ax.set_xlim(0, 100)
    ax.set_xlabel("Share of the attack type's sampled flows (%)", fontsize=9, color=INK2)
    ax.tick_params(axis="x", colors=INK2, labelsize=8)
    ax.tick_params(axis="y", length=0, labelsize=9, colors=INK)
    ax.grid(axis="x", color=GRID, lw=1)
    ax.set_axisbelow(True)
    for sp in ("top", "right", "left"):
        ax.spines[sp].set_visible(False)
    ax.spines["bottom"].set_color(AXIS)
    ax.set_title("Attack flows identical to at least one benign flow", fontsize=10.5, color=INK, loc="left", pad=22)
    ax.text(0, 1.02, "Same values in all 59 behavioural features; CIC-DDoS2019 day 01-12 sample",
            transform=ax.transAxes, fontsize=8.5, color=INK2)
    fig.text(0.01, 0.01, "Other attack types: under 1%. No per-flow model can separate these flows from their "
             "benign twins.", fontsize=7.5, color=INK2)
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)


def write_report(results_dir: str | Path, out_dir: str | Path, profile_path: str | Path | None = None) -> Path:
    res, out = Path(results_dir), Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    summary = pd.read_csv(res / "summary.csv")
    detection = pd.read_csv(res / "detection.csv")
    fam = family_table(detection)
    parts = ["# Evaluation results\n", "## All runs\n", headline_table(summary), "\n",
             f"## Per attack type ({PRIMARY[0]}, {PRIMARY[1]} features)\n",
             fam.map(_pct).to_markdown(), "\n"]
    benign = detection[(detection["model"] == PRIMARY[0]) & (detection["feature_set"] == PRIMARY[1])
                       & detection["group"].str.startswith("BENIGN/")]
    if len(benign):
        b = benign.groupby(["run", "group"])[["flows", "flagged"]].sum().reset_index()
        b["share"] = (b["flagged"] / b["flows"]).map(lambda v: _pct(v, 2))
        parts += ["## Benign flows flagged, by protocol\n", b.to_markdown(index=False), "\n"]
    dumbbell(fam, out / "fig_recall_random_vs_unseen.png")
    if profile_path and Path(profile_path).exists():
        identical_bars(json.loads(Path(profile_path).read_text()), out / "fig_identical_to_benign.png")
    path = out / "report.md"
    path.write_text("\n".join(parts))
    return path
