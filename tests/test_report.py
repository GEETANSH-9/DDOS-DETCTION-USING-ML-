from pathlib import Path

from ddos_detection.cli import main

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "v2"


def test_report_command_writes_both_figures(tmp_path):
    out = tmp_path / "report"
    argv = ["report", "--results", str(RESULTS / "evaluation"), "--out", str(out),
            "--profile", str(RESULTS / "data_profile_01-12.json")]
    assert main(argv) == 0
    assert (out / "report.md").stat().st_size > 0
    assert (out / "fig_recall_random_vs_unseen.png").stat().st_size > 0
    assert (out / "fig_identical_to_benign.png").stat().st_size > 0


def test_report_command_uses_default_profile(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    out = tmp_path / "report"
    assert main(["report", "--results", str(RESULTS / "evaluation"), "--out", str(out)]) == 0
    assert (out / "fig_identical_to_benign.png").exists()
