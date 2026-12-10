"""Known CIC-DDoS2019 files: sizes, SHA-256 and flow counts of the copies used for the results."""

from __future__ import annotations

import hashlib
import json
from importlib import resources
from pathlib import Path


def registry() -> dict:
    return json.loads(resources.files("ddos_detection").joinpath("data/cic_ddos2019.json").read_text())


def sha256_file(path: str | Path, chunk: int = 1 << 22) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


def verify_files(data_dir: str | Path, day: str = "01-12", check_hash: bool = True) -> dict:
    """Compare the full CSVs in DATA_DIR with the registry (size always, SHA-256 unless check_hash=False)."""
    entry = registry()["days"][day]
    if not entry["files"]:
        raise ValueError(f"no registered files for day {day}: {entry.get('note', '')}")
    rows = []
    for f in entry["files"]:
        p = Path(data_dir) / f["name"]
        row = {"name": f["name"], "exists": p.exists()}
        if p.exists():
            row["size_ok"] = p.stat().st_size == f["bytes"]
            if check_hash:
                row["sha256_ok"] = sha256_file(p) == f["sha256"]
        row["ok"] = row["exists"] and row.get("size_ok", False) and row.get("sha256_ok", True)
        rows.append(row)
    return {"day": day, "files": rows}
