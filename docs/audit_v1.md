# Audit of v1 (10 December 2026)

v1 reported 99.9% accuracy and ROC-AUC 1.000. This audit re-ran it on the real CIC-DDoS2019 data to find out
what that number means. Every figure below comes from a file in [`results/audit_v1/`](../results/audit_v1),
produced by the scripts in [`scripts/audit_v1/`](../scripts/audit_v1).

## Data

- All 11 CIC-DDoS2019 day-1 CSVs (folder `CSV-01-12`): 50,063,112 flows, 56,863 of them benign. These totals
  match the published dataset. Per-file counts are in `results/audit_v1/day1_counts/`.
- v1's own training file `ddos_training_dataset.csv`, the Wi-Fi capture `real_benign_traffic.csv` and two
  `attack_log.csv` files written by the live detector.
- For large files, every benign flow was kept, plus a uniform reservoir sample of 20,000 flows per attack label.
- The saved `final_ddos_rf_model.pkl` cannot be trusted outside scikit-learn 1.3.2: loaded in 1.9 it scores
  98.6% on its own data. Results therefore come from re-running `3_retrain.py`'s exact settings and seed.

## Findings

| Check | Result |
| --- | --- |
| `3_retrain.py` re-run on its own training file | 100% accuracy, ROC-AUC 1.000 on 936 test flows |
| Rows actually used for training | 2,715 lab attack flows and 1,965 lab benign flows |
| Wi-Fi rows | All 750 dropped by the `Total Fwd Packets >= 3` filter, because the capture has no such column |
| Protocol mix of the training rows | 99.8% of attack flows are UDP; 85.9% of benign flows are TCP |
| One feature on its own (5-fold CV) | Min Packet Length: 99.8% accuracy. Protocol: 99.1% |
| Identifier features removed | Still 100%, because packet sizes carry the same shortcut |
| Trained like v1, scored on all day-1 attack types | Unseen reflection floods (MSSQL, NTP, SNMP, SSDP, TFTP): 98.9-100% flagged. SYN: 0 of 20,000. WebDDoS: 0 of 439. UDP-lag: 13.3% |
| Trained like v1, benign flows from unseen files | 1 of 47,985 flagged; none above the 0.8 alert threshold |
| Why TCP attacks are missed | Every SYN and WebDDoS flow, like 62% of benign flows, contains a packet with no payload; no reflection flow does |
| Leave-one-attack-out with all other types in training | Every held-out flood type 99.1-100%, including SYN (99.98%); WebDDoS 0% |
| Flows below the live detector's 3-packet minimum | 99.7% of DNS-reflection, 99.8% of LDAP and 90.3% of SYN-flood flows |
| Lab benign flows lost to resample-then-deduplicate | 3,152 eligible, 1,965 kept (62.3%; 63.2% expected from that bug) |
| Wi-Fi capture against CIC lab benign | Median Min Packet Length 54 bytes against 0; ROC-AUC 1.000 to tell them apart |
| Live alert logs | 42,830 alerts in one run, all from the SYN-rate rule; one flow logged 11,441 times |
| Label quality | 86.7% of flows labelled UDP-lag are TCP |

## What v2 changes as a result

1. Train on every attack type, so TCP floods are in the training data.
2. Drop identifier features (ports, Protocol, Inbound, Init_Win) from the model.
3. Score every flow, not only flows with 3 or more forward packets, and add per-destination features.
4. Report per-attack recall, false-alarm rate and leave-one-attack-out results instead of one accuracy number.
5. Compute features with one extractor that matches CICFlowMeter, for both training and live detection.
6. Save models with their library versions and feature list, and test the pipeline in CI.

## Reproduce

```bash
python3 scripts/audit_v1/run_segments.py <CSV-01-12 dir> /tmp/segs 20000 99999 4
for f in <CSV-01-12 dir>/*.csv; do python3 scripts/audit_v1/sample_fast.py merge "$f" /tmp/segs samples 20000; done
python3 scripts/audit_v1/analyze_training_set.py <v1 folder> results/audit_v1
python3 scripts/audit_v1/eval_day1.py samples <v1 folder> results/audit_v1/day1
python3 scripts/audit_v1/profile_and_checks.py samples <v1 folder> results/audit_v1/day1
```
