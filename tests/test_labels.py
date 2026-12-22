import json

import pandas as pd

from ddos_detection.cli import main
from ddos_detection.labels import apply_label_options, relabel_udplag_as_syn
from ddos_detection.schema import LABEL


def test_relabel_moves_only_udplag_flows_from_13_29(day1):
    out, n = relabel_udplag_as_syn(day1, "13:29:00")
    late = (day1["attack_family"] == "UDP-lag") & (day1["ts"].dt.strftime("%H:%M:%S") >= "13:29:00")
    assert n == int(late.sum()) > 0
    assert (out.loc[late, "attack_family"] == "SYN").all() and (out.loc[late, LABEL] == "Syn").all()
    assert out.loc[~late].equals(day1.loc[~late])                    # everything else untouched
    assert (out["attack_family"] == "UDP-lag").sum() == (day1["attack_family"] == "UDP-lag").sum() - n


def test_relabel_does_not_change_its_input(day1):
    before = day1["attack_family"].copy()
    relabel_udplag_as_syn(day1)
    pd.testing.assert_series_equal(day1["attack_family"], before)


def test_option_is_off_by_default(day1):
    assert apply_label_options(day1, {}, log=lambda _: None) is day1


def test_cli_evaluate_with_relabel_option(tmp_path, fixture_dir):
    cfg = tmp_path / "eval.toml"
    cfg.write_text('[evaluation]\nday = "01-12"\ntarget_fpr = 0.05\nrelabel_udplag_as_syn_from = "13:29:00"\n\n'
                   '[[run]]\nprotocol = "random_split"\nmodels = ["logreg"]\nfeature_sets = ["behavioural"]\n')
    assert main(["evaluate", "--data", str(fixture_dir), "--config", str(cfg), "--out", str(tmp_path / "r")]) == 0
    info = json.loads((tmp_path / "r" / "run_info.json").read_text())
    assert info["config"]["evaluation"]["relabel_udplag_as_syn_from"] == "13:29:00"


def test_label_check_table_compares_both_sides(tmp_path, fixture_dir):
    import importlib.util
    from pathlib import Path

    spec = importlib.util.spec_from_file_location(
        "label_check_table", Path(__file__).resolve().parents[1] / "scripts" / "label_check_table.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    base = ('[evaluation]\nday = "01-12"\ntarget_fpr = 0.05\n{opt}\n[[run]]\nprotocol = "leave_one_attack_out"\n'
            'models = ["logreg"]\nfeature_sets = ["behavioural"]\nparams = {{ families = ["SYN", "UDP-lag"] }}\n\n'
            '[[run]]\nprotocol = "temporal"\nparams = {{ cutoff = "2018-12-01 13:04:45.92" }}\n'
            'models = ["logreg"]\nfeature_sets = ["behavioural"]\n')
    for side, opt in (("off", ""), ("on", 'relabel_udplag_as_syn_from = "13:29:00"\n')):
        (tmp_path / f"{side}.toml").write_text(base.format(opt=opt))
        assert main(["evaluate", "--data", str(fixture_dir), "--config", str(tmp_path / f"{side}.toml"),
                     "--out", str(tmp_path / side)]) == 0
    assert mod.main(["--off", str(tmp_path / "off"), "--on", str(tmp_path / "on")]) == 0
    t = pd.read_csv(tmp_path / "on" / "comparison.csv")
    lag = t[(t["run"] == "temporal") & (t["group"] == "UDP-lag")].iloc[0]
    syn = t[(t["run"] == "temporal") & (t["group"] == "SYN")].iloc[0]
    assert lag["flows_off"] - lag["flows_on"] == syn["flows_on"] - syn["flows_off"] > 0
    assert "Later in the day" in (tmp_path / "on" / "comparison.md").read_text()
