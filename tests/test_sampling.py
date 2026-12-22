import csv
import json
from collections import Counter

import pytest

from ddos_detection import sampling


def _labels(path):
    with open(path, newline="") as f:
        rows = list(csv.reader(f))
    return rows[0], Counter(r[-1].strip() for r in rows[1:]), rows[1:]


def test_run_and_merge_keep_all_benign_and_k_per_attack(tmp_path, fixture_dir):
    src = fixture_dir / "UDPLag.sample.csv"
    data = tmp_path / "data"
    data.mkdir()
    (data / "UDPLag.csv").write_bytes(src.read_bytes())
    header, truth, _ = _labels(data / "UDPLag.csv")
    seg_bytes = 8_000                      # several segments even for a small file
    info = sampling.run([data / "UDPLag.csv"], tmp_path / "work", k=10, budget_s=60, parallel=2,
                        segment_bytes=seg_bytes)
    assert info["still_pending"] == 0 and info["finished"] > 1
    summary = sampling.merge(data / "UDPLag.csv", tmp_path / "work", tmp_path / "out", k=10, segment_bytes=seg_bytes)
    assert summary["flows_per_label"] == dict(sorted(truth.items()))
    out_header, got, rows = _labels(tmp_path / "out" / "UDPLag.sample.csv")
    assert out_header == header
    assert got["BENIGN"] == truth["BENIGN"]
    assert got["UDP-lag"] == got["WebDDoS"] == 10
    assert all(len(r) == len(header) for r in rows)


def test_sample_is_deterministic(tmp_path, fixture_dir):
    data = tmp_path / "data"
    data.mkdir()
    (data / "Syn.csv").write_bytes((fixture_dir / "Syn.sample.csv").read_bytes())
    outs = []
    for i in range(2):
        sampling.run([data / "Syn.csv"], tmp_path / f"w{i}", k=7, budget_s=60, parallel=1, segment_bytes=5_000)
        sampling.merge(data / "Syn.csv", tmp_path / f"w{i}", tmp_path / f"o{i}", k=7, segment_bytes=5_000)
        outs.append((tmp_path / f"o{i}" / "Syn.sample.csv").read_text())
    assert outs[0] == outs[1]


def test_merge_refuses_missing_segment(tmp_path, fixture_dir):
    data = tmp_path / "data"
    data.mkdir()
    (data / "Syn.csv").write_bytes((fixture_dir / "Syn.sample.csv").read_bytes())
    sampling.run([data / "Syn.csv"], tmp_path / "w", k=5, budget_s=60, parallel=1, segment_bytes=5_000)
    next((tmp_path / "w").glob("*.seg1.json")).unlink()
    with pytest.raises(FileNotFoundError):
        sampling.merge(data / "Syn.csv", tmp_path / "w", tmp_path / "o", k=5, segment_bytes=5_000)


def test_counts_file_is_written(tmp_path, fixture_dir):
    data = tmp_path / "data"
    data.mkdir()
    (data / "TFTP.csv").write_bytes((fixture_dir / "TFTP.sample.csv").read_bytes())
    sampling.run([data / "TFTP.csv"], tmp_path / "w", k=5, budget_s=60, parallel=1)
    sampling.merge(data / "TFTP.csv", tmp_path / "w", tmp_path / "o", k=5)
    counts = json.loads((tmp_path / "o" / "TFTP.counts.json").read_text())
    assert counts["rows_in_sample_per_label"] == {"BENIGN": 12, "TFTP": 5}
