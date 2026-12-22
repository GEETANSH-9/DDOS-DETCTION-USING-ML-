"""Scripts that turn committed results into the tables quoted in README.md and docs/."""

import importlib.util
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_compare_eval_on_committed_results(tmp_path):
    mod = _load("compare_eval")
    a, b = ROOT / "results/v2/evaluation", ROOT / "results/v2/reproduce_macos/evaluation"
    assert mod.main([str(a), str(a), "--out", str(tmp_path / "same")]) == 0
    same = pd.read_csv(tmp_path / "same" / "comparison.csv")
    assert (same["attack_recall_diff"] == 0).all() and (same["_merge"] == "both").all()
    assert mod.main([str(a), str(b), "--out", str(tmp_path / "mac")]) == 0
    committed = pd.read_csv(ROOT / "results/v2/reproduce_macos/comparison.csv")
    pd.testing.assert_frame_equal(pd.read_csv(tmp_path / "mac" / "comparison.csv"), committed)
