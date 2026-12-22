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


def test_context_report_on_fixture_flows(tmp_path):
    from ddos_detection import context as C
    from ddos_detection.io import read_day

    fix = ROOT / "tests" / "fixtures" / "day1"
    C.augment_samples(C.ContextIndex.from_frame(read_day(fix, "01-12")), fix, tmp_path / "aug", log=lambda _: None)
    mod = _load("context_report")
    assert mod.main(["--data", str(tmp_path / "aug"), "--out", str(tmp_path / "r"), "--top", "3"]) == 0
    t = pd.read_csv(tmp_path / "r" / "busiest_benign.csv")
    assert set(t["feature_set"]) == {"behavioural", "behavioural+context"}
    assert set(t["protocol"]) == {"random_split", "temporal"}
    total = t[t["destination"] == "all benign"]
    assert (t.groupby(["protocol", "feature_set"])["benign_flows"].max().values == total["benign_flows"].values).all()
