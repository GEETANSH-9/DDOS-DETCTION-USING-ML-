import json

import numpy as np
import pytest

from ddos_detection import evaluate, model_io, train
from ddos_detection.cli import main


def test_evaluate_small_grid(day1):
    runs = [evaluate.RunSpec("random_split", ["logreg", "threshold:Min Packet Length"], ["behavioural"]),
            evaluate.RunSpec("leave_one_attack_out", ["logreg"], ["behavioural"], params={"families": ["SYN"]})]
    res = evaluate.evaluate(day1, runs, target_fpr=0.05, log=lambda _: None)
    s = res["summary"]
    assert len(s) == 3
    assert s["benign_fpr"].between(0, 1).all() and s["attack_recall"].between(0, 1).all()
    det = res["detection"]
    assert {"BENIGN", "SYN"} <= set(det.loc[det["split"] == "SYN", "group"])


def test_train_save_load_and_self_check(tmp_path, fixture_dir):
    info = train.train_detector(fixture_dir, tmp_path / "det", model="logreg", importance=False)
    assert 0 <= info["validation_benign_fpr"] <= 1
    det = model_io.load_detector(tmp_path / "det")
    card = json.loads((tmp_path / "det" / "model_card.json").read_text())
    assert card["features"] == det.features and card["threshold"] == det.threshold
    det.reference_scores = det.reference_scores + 0.01      # simulate a library that scores differently
    with pytest.raises(RuntimeError):
        det.self_check()


def test_cli_evaluate_and_score(tmp_path, fixture_dir):
    cfg = tmp_path / "eval.toml"
    cfg.write_text('[evaluation]\nday = "01-12"\ntarget_fpr = 0.05\n\n[[run]]\nprotocol = "random_split"\n'
                   'models = ["logreg"]\nfeature_sets = ["behavioural"]\n')
    assert main(["evaluate", "--data", str(fixture_dir), "--config", str(cfg), "--out", str(tmp_path / "r")]) == 0
    assert (tmp_path / "r" / "summary.csv").exists() and (tmp_path / "r" / "run_info.json").exists()
    assert main(["train", "--data", str(fixture_dir), "--out", str(tmp_path / "m"), "--model", "logreg"]) == 0
    flows = fixture_dir / "Syn.sample.csv"
    assert main(["score", "--model", str(tmp_path / "m"), str(flows), "--out", str(tmp_path / "s.csv")]) == 0
    import pandas as pd
    scored = pd.read_csv(tmp_path / "s.csv")
    assert {"attack_score", "alert", "Label"} <= set(scored.columns) and len(scored) == 37
    assert np.isfinite(scored["attack_score"]).all()
