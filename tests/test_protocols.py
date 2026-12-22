import numpy as np
import pandas as pd

from ddos_detection import protocols


def _families(df, idx):
    return set(df["attack_family"].iloc[idx])


def test_random_split_covers_every_row_once(day1):
    (s,) = protocols.make_splits(day1, "random_split")
    all_rows = np.concatenate([s.train, s.val, s.test])
    assert len(all_rows) == len(day1) == len(np.unique(all_rows))


def test_leave_one_attack_out_holds_out_one_family_and_later_benign(day1):
    splits = protocols.make_splits(day1, "leave_one_attack_out")
    assert len(splits) == 12
    for s in splits:
        assert _families(day1, s.test) == {s.name, "BENIGN"}
        assert s.name not in _families(day1, np.concatenate([s.train, s.val]))
        ts, fam = day1["ts"], day1["attack_family"]
        train_benign = ts.iloc[s.train][fam.iloc[s.train] == "BENIGN"]
        test_benign = ts.iloc[s.test][fam.iloc[s.test] == "BENIGN"]
        assert train_benign.max() <= test_benign.min()


def test_temporal_split_respects_the_cutoff(day1):
    cut = pd.Timestamp("2018-12-01 13:04:45.92")
    (s,) = protocols.make_splits(day1, "temporal", cutoff=str(cut))
    assert (day1["ts"].iloc[np.concatenate([s.train, s.val])] < cut).all()
    assert (day1["ts"].iloc[s.test] >= cut).all()
    assert _families(day1, s.test) == {"BENIGN", "SYN", "TFTP", "UDP-lag", "WebDDoS"}


def test_file_holdout_tests_on_other_files(day1):
    train_files = ["DrDoS_DNS.csv", "DrDoS_LDAP.csv", "DrDoS_NetBIOS.csv", "DrDoS_UDP.csv"]
    (s,) = protocols.make_splits(day1, "file_holdout", train_files=train_files)
    assert set(day1["source_file"].iloc[np.concatenate([s.train, s.val])]) == set(train_files)
    assert not set(day1["source_file"].iloc[s.test]) & set(train_files)


def test_family_split_is_identical_across_folds(day1):
    a = protocols.make_splits(day1, "leave_one_attack_out", families=["DNS"])[0]
    b = protocols.make_splits(day1, "leave_one_attack_out", families=["LDAP"])[0]
    syn_val_a = set(a.val[day1["attack_family"].iloc[a.val] == "SYN"])
    syn_val_b = set(b.val[day1["attack_family"].iloc[b.val] == "SYN"])
    assert syn_val_a == syn_val_b and syn_val_a
