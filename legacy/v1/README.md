# v1 (May 2026) — kept for reference

These are the original scripts, unchanged, so the move from v1 to v2 stays visible.
`README_v1.md` is the original README, including its 99.9% accuracy claim.

An audit of v1 on the real CIC-DDoS2019 day-1 data (December 2026) found that the 99.9% holds for UDP
reflection floods but the model flags 0 of 20,000 SYN-flood flows and 0 of 439 WebDDoS flows, that the
Wi-Fi capture never reached training, and that live features are computed differently from training
features. The full findings are in [`docs/audit_v1.md`](../../docs/audit_v1.md); v2 is built to fix them.

| File | Role in v1 |
| --- | --- |
| `1_combinedataset.py` | Builds the training set from four DrDoS CSVs plus a Wi-Fi capture |
| `2RFfeatureselect.py` | Random Forest importance ranking (reads a `.pkl` with `read_csv`, so it fails as committed) |
| `3_retrain.py` | Random 80/20 split; Random Forest and XGBoost |
| `5caputerdanalazed.py` | Scapy live capture, 15-second flow window, model plus hand-written rules |
| `7_live_streamlit_ids.py` | Streamlit dashboard over the live detector |
| `visualtree.py` | Plots one tree of the forest |
| `requirements.txt` | A full `pip freeze` of the original Mac environment |
