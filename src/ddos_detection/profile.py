"""Data-quality profile of CICFlowMeter CSVs: what is in the data and what is wrong with it."""

from __future__ import annotations

import numpy as np
import pandas as pd

from .features import feature_frame
from .flowmeter.flow import CIC2019_FLAG_COLUMNS
from .flowmeter.packet import ACK, RST, SYN
from .metrics import protocol_name, row_hashes
from .registry import registry
from .schema import BEHAVIOURAL, BENIGN, PROTOCOL

_IP_192_168_50_1 = (192 << 24) + (168 << 16) + (50 << 8) + 1 - (1 << 32)   # -1062718975


def _in_window(ts: pd.Series, start: str, end: str) -> pd.Series:
    t = ts.dt.hour * 3600 + ts.dt.minute * 60 + ts.dt.second + ts.dt.microsecond / 1e6
    h0, m0 = map(int, start.split(":"))
    h1, m1 = map(int, end.split(":"))
    return (t >= h0 * 3600 + m0 * 60) & (t < h1 * 3600 + m1 * 60 + 60)


def profile(df: pd.DataFrame) -> dict:
    fam = df["attack_family"]
    out: dict = {"flows": int(len(df)), "flows_per_family": fam.value_counts().sort_index().astype(int).to_dict()}
    proto = df[PROTOCOL].map(protocol_name)
    out["protocol_share_per_family"] = (pd.crosstab(fam, proto, normalize="index").round(4)).to_dict(orient="index")
    out["first_last_timestamp_per_family"] = {
        f: [str(g.min()), str(g.max())] for f, g in df.groupby("attack_family")["ts"]}

    num = df.select_dtypes("number")
    out["constant_columns"] = sorted(c for c in num.columns if num[c].nunique(dropna=False) == 1
                                     and c not in ("is_attack",))
    out["non_finite_values"] = {c: {"inf": int(np.isinf(num[c]).sum()), "nan": int(num[c].isna().sum())}
                                for c in num.columns if (~np.isfinite(num[c])).any()}
    out["zero_duration_flows"] = int((df["Flow Duration"] == 0).sum()) if "Flow Duration" in df else None

    if {"Fwd Header Length", "Total Fwd Packets"} <= set(df.columns):
        udp = df[df[PROTOCOL] == 17]
        per_pkt = udp["Fwd Header Length"] / udp["Total Fwd Packets"]
        wrong = per_pkt != 8
        cols = [c for c in ("Fwd Header Length", "Bwd Header Length", "min_seg_size_forward") if c in df]
        has_ip = (df[cols] % _IP_192_168_50_1 == 0) & (df[cols] != 0)
        out["udp_header_length_not_8_bytes_per_packet"] = {
            "udp_flows": int(len(udp)), "share": float(wrong.mean()),
            "share_per_family": udp.assign(w=wrong).groupby("attack_family")["w"].mean().round(4).to_dict()}
        out["header_columns_holding_192.168.50.1_as_int32"] = {
            "flows": int(has_ip.any(axis=1).sum()),
            "per_family": df.loc[has_ip.any(axis=1), "attack_family"].value_counts().astype(int).to_dict()}

    flag_cols = {f: c for c, f in CIC2019_FLAG_COLUMNS.items() if c in df.columns}
    if {SYN, ACK, RST} <= set(flag_cols) and PROTOCOL in df.columns:
        tcp = df[df[PROTOCOL] == 6]
        first = {f: pd.to_numeric(tcp[c], errors="coerce") > 0 for f, c in flag_cols.items()}
        starts_ok = first[SYN] | first[ACK] | first[RST]
        syn_family = (tcp["attack_family"] == "SYN").to_numpy()
        out["tcp_first_packet_flags"] = {
            "column_mapping": "flowmeter.CIC2019_FLAG_COLUMNS (checked on day 01-12)",
            "tcp_flows": int(len(tcp)),
            "share_starting_with_syn_ack_or_rst": float(starts_ok.mean()) if len(tcp) else None,
            "syn_flood_share_starting_with_syn": float(first[SYN][syn_family].mean()) if syn_family.any() else None,
            "share_with_each_first_packet_flag": {c: float(first[f].mean()) for f, c in flag_cols.items()},
        }

    days = df["day"].unique().tolist() if "day" in df else []
    windows = registry()["days"].get(days[0], {}).get("published_attack_windows", {}) if len(days) == 1 else {}
    if windows:
        inside = {}
        for f, (a, b) in windows.items():
            g = df.loc[fam == f, "ts"]
            if len(g):
                inside[f] = {"flows": int(len(g)), "share_inside_published_window": float(_in_window(g, a, b).mean()),
                             "published_window": f"{a}-{b}"}
        out["labels_vs_published_attack_windows"] = inside

    feats = [c for c in BEHAVIOURAL if c in df.columns]
    if feats:
        h = row_hashes(feature_frame(df, feats))
        dup = pd.Series(h).duplicated(keep="first").to_numpy()
        out["behavioural_duplicate_share_per_family"] = (
            pd.Series(dup).groupby(fam.to_numpy()).mean().round(4).to_dict())
        b_hashes = set(h[(fam == BENIGN).to_numpy()])
        out["attack_flows_identical_to_a_benign_flow"] = {
            f: float(np.isin(h[(fam == f).to_numpy()], list(b_hashes)).mean())
            for f in sorted(set(fam) - {BENIGN})}
    return out
