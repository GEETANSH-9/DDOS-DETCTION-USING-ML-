# Model card: `models/hgb_behavioural_01-12`

## Summary

A flow-level DDoS detector: histogram gradient boosting over 59 behavioural CICFlowMeter features, trained on
the CIC-DDoS2019 day 01-12 sample, with an alert threshold set for at most 0.1% false alarms on recent benign
traffic. Machine-readable details, including every hyper-parameter, are in
[`model_card.json`](../models/hgb_behavioural_01-12/model_card.json).

| | |
| --- | --- |
| Model | scikit-learn `HistGradientBoostingClassifier`: 200 trees, 31 leaves, learning rate 0.1, L2 1.0, balanced class weights, seed 42 |
| Input | the 59 `behavioural` features ([schema.py](../src/ddos_detection/schema.py)), as CICFlowMeter-V3 / `ddos_detection.flowmeter` compute them |
| Output | attack score in [0, 1]; alert when the score is above 0.0943 |
| Training data | 221,841 flows: 80% of each attack type's 20,000-flow sample, and the earliest 80% of the 56,863 benign flows by time |
| Validation data | 55,461 flows: the other 20% of each attack type, and the latest 11,373 benign flows |
| Saved with | Python 3.13, scikit-learn 1.9.1, numpy 2.5, pandas 3.0 (see `environment` in the JSON card) |
| File | `detector.joblib`, 309 KB; its SHA-256 is in the JSON card |

## Validation results (attack types seen in training)

At the chosen threshold, 8 of 11,373 validation benign flows (0.07%) score above it: 8 of 6,439 TCP flows,
0 of 4,755 UDP flows and 0 of 179 other flows. Every attack type except WebDDoS is caught at 99.95-100%;
WebDDoS 54 of 88.

These are in-distribution numbers: the same attack types, from the same capture, were in training. They are not
estimates of performance on new attacks or new networks; those are in [evaluation.md](evaluation.md). The SYN
result in particular depends on which benign flows the threshold is set on: SYN is caught 100% here, where the
validation benign flows are the latest in the day, but 39.5% in the random-split evaluation, because 74.5% of
SYN-flood flows are identical to some benign flow.

## What the model relies on

Permutation importance on 20,000 validation flows (drop in average precision when one feature is shuffled):
the column named `ACK Flag Count` matters most (0.0020). In CIC-DDoS2019 that column holds the SYN flag of the
flow's first packet ([data card](data_card.md), finding 2). Every other feature scores 0.0002 or less, which
means the information is spread over correlated features (sizes, counts and timings), not that they are unused.

## Intended use

- Research and teaching: scoring CICFlowMeter-format flows, replaying captures (`ddos-detect replay`), and
  comparing evaluation protocols.
- Not for production. The model has seen one day of traffic from one lab testbed. Its false-alarm rate on real
  networks is unknown.

## Limitations

- **Per-flow ceiling.** 74.5% of SYN-flood flows, 57.1% of UDP-lag flows and 31.7% of WebDDoS flows are
  identical to a benign flow in all 59 features. Catching those needs features across flows (roadmap, phase 3).
  The live pipeline groups flagged flows by destination for that reason.
- **Label noise.** Most UDP-lag flows are very likely mislabelled SYN-flood flows.
- **Feature quirks are part of the contract.** The model expects CICFlowMeter-V3 behaviour (first packet counted
  twice, flags from the first packet in permuted columns). Use `ddos_detection.flowmeter`, which reproduces it,
  rather than another flow exporter.
- **Pickle.** `detector.joblib` is a pickle: load only files you trust. `load_detector` re-scores 256 stored
  validation flows and refuses to continue if any score changed, which catches library-version breakage like
  v1's.
