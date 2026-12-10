"""Load CICFlowMeter CSVs: full CIC-DDoS2019 files or samples made by ddos_detection.sampling."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

import pandas as pd

from .sampling import DAY_FILES
from .schema import BENIGN, LABEL, TIMESTAMP, attack_family

_COMPRESSION = (".xz", ".gz", ".bz2", ".zip")


def source_name(path: str | Path) -> str:
    """'TFTP.sample.csv.xz' -> 'TFTP.csv', so samples and full files share one name."""
    name = Path(path).name
    for suffix in _COMPRESSION:
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name.replace(".sample.csv", ".csv")


def read_flows(path: str | Path, day: str | None = None, nrows: int | None = None) -> pd.DataFrame:
    """Read one CICFlowMeter CSV and add: attack_family, is_attack, source_file, ts (and day)."""
    df = pd.read_csv(path, low_memory=False, nrows=nrows)
    df.columns = [str(c).strip() for c in df.columns]
    if LABEL not in df.columns:
        raise ValueError(f"{path}: no {LABEL!r} column; is this a CICFlowMeter CSV?")
    df[LABEL] = df[LABEL].astype(str).str.strip()
    df["attack_family"] = df[LABEL].map(attack_family)
    df["is_attack"] = (df["attack_family"] != BENIGN).astype("int8")
    df["source_file"] = source_name(path)
    if day is not None:
        df["day"] = day
    if TIMESTAMP in df.columns:
        df["ts"] = pd.to_datetime(df[TIMESTAMP].astype(str).str.strip(), format="ISO8601", errors="coerce")
    return df


def find_day_files(directory: str | Path, day: str) -> list[Path]:
    """Locate one day's files in DIRECTORY, as full CSVs or samples, compressed or not."""
    directory = Path(directory)
    found = []
    for name in DAY_FILES[day]:
        stem = name[: -len(".csv")]
        candidates = [directory / f"{stem}{mid}{comp}" for mid in (".sample.csv", ".csv")
                      for comp in ("",) + _COMPRESSION]
        hit = next((c for c in candidates if c.exists()), None)
        if hit is None:
            raise FileNotFoundError(f"no file for {name} in {directory}")
        found.append(hit)
    return found


def read_day(directory: str | Path, day: str = "01-12", files: Iterable[str | Path] | None = None) -> pd.DataFrame:
    paths = [Path(p) for p in files] if files else find_day_files(directory, day)
    return pd.concat([read_flows(p, day=day) for p in paths], ignore_index=True)
