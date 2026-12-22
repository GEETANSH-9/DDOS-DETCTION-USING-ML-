"""Optional label corrections, switched on in an evaluation config. None is applied by default.

relabel_udplag_as_syn: CIC-DDoS2019 day 01-12 labels flows from 13:29:00 on as UDP-lag, although they fall in
the published SYN-flood window (13:29-13:34), are TCP and start with a SYN (docs/data_card.md, finding 7).
This option relabels them as Syn so results can be compared with and without the correction.
"""

from __future__ import annotations

import pandas as pd

from .schema import LABEL

UDPLAG_FAMILY = "UDP-lag"
SYN_FAMILY, SYN_LABEL = "SYN", "Syn"


def relabel_udplag_as_syn(df: pd.DataFrame, from_time: str = "13:29:00") -> tuple[pd.DataFrame, int]:
    """Return a copy in which UDP-lag flows whose time of day is FROM_TIME or later are labelled Syn,
    and the number of flows changed. Uses the parsed `ts` column (added by io.read_flows)."""
    if "ts" not in df.columns:
        raise ValueError("relabel_udplag_as_syn needs the parsed 'ts' column")
    cutoff = pd.Timedelta(from_time)
    since_midnight = df["ts"] - df["ts"].dt.normalize()
    mask = (df["attack_family"] == UDPLAG_FAMILY) & (since_midnight >= cutoff)
    if "day" in df.columns:                     # finding 7 is about day 01-12 only
        mask &= df["day"] == "01-12"
    out = df.copy()
    out.loc[mask, LABEL] = SYN_LABEL
    out.loc[mask, "attack_family"] = SYN_FAMILY
    return out, int(mask.sum())


def apply_label_options(df: pd.DataFrame, evaluation: dict, log=print) -> pd.DataFrame:
    """Apply the label options named in a config's [evaluation] table."""
    from_time = evaluation.get("relabel_udplag_as_syn_from")
    if from_time:
        df, n = relabel_udplag_as_syn(df, str(from_time))
        log(f"relabelled {n:,} UDP-lag flows from {from_time} on as Syn")
    return df
