"""Ways to split flows into training, validation and test sets.

Every protocol returns Split objects holding row positions. The validation rows come from the training
side only and are used for one thing: choosing the alert threshold. Test rows are never seen before
scoring.

Benign flows are split by time in every protocol except random_split: earlier benign traffic is used
for training and later benign traffic for testing, as it would be in deployment.
"""

from __future__ import annotations

import zlib
from collections.abc import Sequence
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from .schema import BENIGN


@dataclass(frozen=True)
class Split:
    protocol: str
    name: str
    train: np.ndarray
    val: np.ndarray
    test: np.ndarray
    notes: dict = field(default_factory=dict)


def _family_split(df: pd.DataFrame, idx: np.ndarray, fraction: float, seed: int) -> tuple[np.ndarray, np.ndarray]:
    """Stratified random split of rows by attack family. Each family's split depends only on the seed and
    its name, so a family is split the same way in every protocol and fold."""
    keep, take = [], []
    fam = df["attack_family"].to_numpy()[idx]
    for f in sorted(set(fam)):
        rows = idx[fam == f]
        rng = np.random.default_rng([seed, zlib.crc32(f.encode())])
        rows = rows[rng.permutation(len(rows))]
        n = int(round(fraction * len(rows)))
        take.append(rows[:n])
        keep.append(rows[n:])
    cat = lambda parts: np.sort(np.concatenate(parts)) if parts else np.array([], dtype=int)  # noqa: E731
    return cat(keep), cat(take)


def _by_time(df: pd.DataFrame, idx: np.ndarray, fraction_last: float) -> tuple[np.ndarray, np.ndarray]:
    """Split rows into (earlier, last `fraction_last`) by timestamp."""
    ts = df["ts"].to_numpy()[idx]
    order = idx[np.argsort(ts, kind="stable")]
    n_last = int(round(fraction_last * len(order)))
    return np.sort(order[: len(order) - n_last]), np.sort(order[len(order) - n_last:])


def _assemble(df, protocol, name, attack_pool, attack_test, benign_pool, benign_test, val_fraction, seed, **notes):
    a_train, a_val = _family_split(df, attack_pool, val_fraction, seed)
    b_train, b_val = _by_time(df, benign_pool, val_fraction)
    return Split(protocol, name,
                 np.sort(np.concatenate([a_train, b_train])),
                 np.sort(np.concatenate([a_val, b_val])),
                 np.sort(np.concatenate([attack_test, benign_test])), notes)


def _indices(df):
    benign = np.flatnonzero(df["attack_family"].to_numpy() == BENIGN)
    attack = np.flatnonzero(df["attack_family"].to_numpy() != BENIGN)
    return benign, attack


def random_split(df: pd.DataFrame, test_fraction: float = 0.2, val_fraction: float = 0.2, seed: int = 42,
                 **_) -> list[Split]:
    """v1's protocol: a stratified random split of all flows, benign included. Optimistic by design."""
    all_idx = np.arange(len(df))
    pool, test = _family_split(df, all_idx, test_fraction, seed)
    train, val = _family_split(df, pool, val_fraction, seed + 1)
    return [Split("random_split", "random_split", train, val, test)]


def leave_one_attack_out(df: pd.DataFrame, benign_train_fraction: float = 0.7, val_fraction: float = 0.2,
                         seed: int = 42, families: Sequence[str] | None = None, **_) -> list[Split]:
    """For each attack family: train on every other family, test on the held-out one and on later benign."""
    benign, attack = _indices(df)
    b_pool, b_test = _by_time(df, benign, 1 - benign_train_fraction)
    fam = df["attack_family"].to_numpy()
    out = []
    for f in families or sorted(set(fam[attack])):
        held = attack[fam[attack] == f]
        rest = attack[fam[attack] != f]
        out.append(_assemble(df, "leave_one_attack_out", f, rest, held, b_pool, b_test, val_fraction, seed,
                             held_out=f))
    return out


def temporal(df: pd.DataFrame, cutoff: str, val_fraction: float = 0.2, seed: int = 42, **_) -> list[Split]:
    """Train on everything before CUTOFF, test on everything from CUTOFF on (attacks and benign)."""
    t = pd.Timestamp(cutoff)
    before = (df["ts"] < t).to_numpy()
    benign, attack = _indices(df)
    if df["ts"].isna().any():
        raise ValueError("temporal split needs a timestamp on every flow")
    return [_assemble(df, "temporal", f"before_{t:%H:%M:%S}", attack[before[attack]], attack[~before[attack]],
                      benign[before[benign]], benign[~before[benign]], val_fraction, seed, cutoff=str(t))]


def file_holdout(df: pd.DataFrame, train_files: Sequence[str], val_fraction: float = 0.2, seed: int = 42,
                 name: str = "file_holdout", **_) -> list[Split]:
    """Train on flows from TRAIN_FILES (attacks and benign), test on flows from every other file."""
    in_train = df["source_file"].isin(list(train_files)).to_numpy()
    unknown = set(train_files) - set(df["source_file"])
    if unknown:
        raise ValueError(f"train_files not in the data: {sorted(unknown)}")
    benign, attack = _indices(df)
    return [_assemble(df, "file_holdout", name, attack[in_train[attack]], attack[~in_train[attack]],
                      benign[in_train[benign]], benign[~in_train[benign]], val_fraction, seed,
                      train_files=list(train_files))]


def cross_day(df: pd.DataFrame, train_day: str, test_day: str, val_fraction: float = 0.2, seed: int = 42,
              **_) -> list[Split]:
    """Train on one capture day, test on another (CIC-DDoS2019: 01-12 -> 03-11)."""
    day = df["day"].to_numpy()
    benign, attack = _indices(df)
    tr, te = day == train_day, day == test_day
    if not tr.any() or not te.any():
        raise ValueError(f"need flows from both days {train_day!r} and {test_day!r}")
    return [_assemble(df, "cross_day", f"{train_day}_to_{test_day}", attack[tr[attack]], attack[te[attack]],
                      benign[tr[benign]], benign[te[benign]], val_fraction, seed)]


PROTOCOLS = {
    "random_split": random_split,
    "leave_one_attack_out": leave_one_attack_out,
    "temporal": temporal,
    "file_holdout": file_holdout,
    "cross_day": cross_day,
}


def make_splits(df: pd.DataFrame, protocol: str, **params) -> list[Split]:
    try:
        fn = PROTOCOLS[protocol]
    except KeyError:
        raise KeyError(f"unknown protocol {protocol!r}; known: {sorted(PROTOCOLS)}") from None
    splits = fn(df, **params)
    for s in splits:
        for a, b in ((s.train, s.val), (s.train, s.test), (s.val, s.test)):
            if np.intersect1d(a, b).size:
                raise AssertionError(f"{s.protocol}/{s.name}: overlapping rows between sets")
    return splits
