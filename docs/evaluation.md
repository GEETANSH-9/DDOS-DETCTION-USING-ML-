# Evaluation

All numbers come from `ddos-detect evaluate` with [`configs/evaluation.toml`](../configs/evaluation.toml) on the
277,302-flow sample of CIC-DDoS2019 day 01-12 ([data card](data_card.md)). Raw outputs are in
[`results/v2/evaluation/`](../results/v2/evaluation) and every table, including the full 35-row one, in
[`results/v2/report.md`](../results/v2/report.md).

## Setup

**Alert threshold.** A detector is only useful at a false-alarm rate people can live with, so every model is
judged at a fixed budget: the threshold is set on the validation benign flows so that at most 0.1% of them
score above it, and test flows are then scored against that threshold. Validation flows come only from the
training side. ROC-AUC is reported as well, but it hides how a model behaves at a usable threshold.

**Models.** `hgb`: scikit-learn histogram gradient boosting (200 trees, 31 leaves, balanced class weights).
`rf_v1`: v1's random forest with v1's settings. `logreg`: logistic regression on log-scaled, standardised
features. Two one-feature baselines: flow packet rate, and minimum packet length (the shortcut the v1 audit
found).

**Feature sets.** `behavioural`: 59 flow statistics, with identifiers, OS window sizes, the corrupt header-length
columns and always-zero columns removed. `v1_23`: v1's 23 features, which include ports, protocol, direction
and window size. `behavioural+protocol`: the 59 plus the protocol number, as an ablation.

**Protocols.**

| Protocol | Train on | Test on | Question it answers |
| --- | --- | --- | --- |
| Random split | 80% of all flows, stratified | the other 20% | v1's method; optimistic, because near-identical flows land on both sides |
| Attack type unseen | all attack types but one, and the first 70% of benign flows by time | the held-out type, and the last 30% of benign flows | Does it catch an attack type it has never seen? 12 folds |
| Later in the day | everything before 13:04:45.92 (the 8 UDP-based reflection and flood attacks, 27,519 benign flows) | everything after (UDP-lag, WebDDoS, SYN, TFTP, 29,344 benign flows) | Trained in the morning, does it hold up in the afternoon? |
| v1's four files | flows from the 4 files v1 trained on | flows from the other 7 files | v1's data situation, with v2's features and models |

In every protocol but the random split, benign flows are split by time, so the test benign traffic is later
than anything the model or its threshold saw.

## Results

Detector on the 59 behavioural features versus v1's features, plus the baselines (full table in
`results/v2/report.md`):

| Protocol | Model, features | Attack flows caught | Worst attack type | Benign flows flagged | ROC-AUC |
| --- | --- | ---: | --- | --- | ---: |
| Random split | hgb, behavioural | 90.1% | SYN 39.5% | 4 of 11,373 | 0.9999 |
| Random split | hgb, v1's 23 | 100.0% | all 100% | 11 of 11,373 | 1.0000 |
| Random split | min packet length rule | 70.1% | SYN 0.0% | 0 of 11,373 | 0.8801 |
| Random split | flow packet rate rule | 0.0% | all 0% | 0 of 11,373 | 0.7734 |
| Attack type unseen | hgb, behavioural | 89.6% | WebDDoS 4.6% | 0-1 of 17,059 per fold | 0.9990 |
| Attack type unseen | hgb, v1's 23 | 100.0% | all 100% | 4-16 of 17,059 per fold | 1.0000 |
| Attack type unseen | rf_v1, v1's 23 | 100.0% | all 100% | 5-464 of 17,059 per fold | 1.0000 |
| Later in the day | hgb, behavioural | 43.3% | SYN 9.8% | 25 of 29,344 | 0.9680 |
| Later in the day | hgb, v1's 23 | 58.7% | SYN 34.8% | 27 of 29,344 | 0.9898 |
| v1's four files | hgb, behavioural | 75.3% | WebDDoS 0.7% | 139 of 47,985 | 0.9754 |

"Attack flows caught" counts every attack type equally (20,000 sampled flows each; WebDDoS has 439).

Per attack type, for the detector (hgb, behavioural):

| Attack type | Random split | Unseen | Later in the day | v1's four files |
| --- | ---: | ---: | ---: | ---: |
| DNS | 98.7% | 98.0% | | |
| LDAP | 100.0% | 100.0% | | |
| MSSQL | 100.0% | 100.0% | | 100.0% |
| NTP | 99.4% | 97.2% | | 99.7% |
| NetBIOS | 99.9% | 99.7% | | |
| SNMP | 100.0% | 100.0% | | 100.0% |
| SSDP | 100.0% | 100.0% | | 100.0% |
| UDP | 100.0% | 100.0% | | |
| TFTP | 99.4% | 99.3% | 99.2% | 99.2% |
| SYN | 39.5% | 38.7% | 9.8% | 9.6% |
| UDP-lag* | 55.2% | 54.2% | 20.5% | 20.5% |
| WebDDoS | 48.9% | 4.6% | 55.1% | 0.7% |

\* Most UDP-lag flows are very likely mislabelled SYN-flood flows ([data card](data_card.md), finding 7).
Empty cells: that attack type is in the training side of that protocol.

![Attack flows flagged per attack type: random split vs attack type unseen](../results/v2/fig_recall_random_vs_unseen.png)

## What this shows

1. **v1's 99.9% came from identifiers.** With v1's 23 features both tree models catch 100% of every attack type
   in the random split and when the type was left out of training, because ports, protocol, direction and
   window size recognise the lab's attacker. The same features flag more of the later benign traffic: up to 464
   of 17,059 benign flows in one fold for v1's random forest, against at most 1 for the behavioural detector.
2. **Reflection and UDP floods are detected from behaviour alone, even when unseen.** Each of the eight
   reflection attacks and TFTP is caught at 97.2-100% when its type was left out of training, with 0 or 1 of
   17,059 later benign flows flagged.
3. **SYN floods, UDP-lag and WebDDoS are not detectable flow by flow.** 74.5% of SYN-flood flows have exactly
   the same 59 feature values as a benign flow, so any per-flow model has to choose between missing them and
   flagging those benign flows. At the 0.1% budget the detector catches 39.5% even in the random split, although
   its ROC-AUC on the SYN fold is 0.99997. These attacks need features across flows: new flows per second and
   half-open connections per destination (roadmap, phase 3).
4. **Training only on morning attacks misses the afternoon's.** Trained on the eight UDP-based attacks before
   13:04, the detector catches TFTP (99.2%) but only 9.8% of the SYN flood.
5. **The ML model adds little over one rule for the UDP attacks.** "Every packet carried payload" (minimum packet
   length above the threshold) catches 70.1% of attack flows with no benign flow flagged, essentially all of the
   UDP attacks. The gradient-boosting model's gain is on the TCP-based attacks and the hardest DNS and NTP flows.
6. **Thresholds drift with the benign traffic they were set on.** Trained on v1's four files, the threshold set
   for 0.1% flags 0.29% of benign flows from the other files.
7. **Random splits overstate.** 65.0% of random-split test flows have an exact copy in the training set (with
   behavioural features), so random-split numbers measure memorisation as much as detection.
8. **The protocol number does not matter.** Adding it changes "attack type unseen" from 89.6% to 89.6% and
   "later in the day" from 43.3% to 43.5%.

## UDP-lag label check

Data card finding 7 says most "UDP-lag" flows are really the start of the SYN flood. To test it, the evaluation
was re-run with the option `relabel_udplag_as_syn_from = "13:29:00"`. It relabels 17,328 of the 20,000 sampled
UDP-lag flows as Syn. Both sides ran on the same machine (macOS, scikit-learn 1.10.0), so the "off" column can
differ slightly from the tables above. Detection rates for `hgb` with behavioural features, from
[results/v2/label_check/on/comparison.md](../results/v2/label_check/on/comparison.md):

| | Attack type unseen, off | on | Later in the day, off | on |
| --- | ---: | ---: | ---: | ---: |
| UDP-lag | 54.2% (of 20,000) | 99.4% (of 2,672) | 20.5% | 99.7% |
| SYN | 38.7% (of 20,000) | 18.1% (of 37,328) | 9.8% | 9.1% |
| All attacks | 89.6% | 85.4% | 43.3% | 43.3% |
| Benign flagged | 1 of 17,059 | 7 of 17,059 | 25 of 29,344 | 25 of 29,344 |

- **What is left of UDP-lag is easy to detect.** The 2,672 flows before 13:29 are UDP, as a UDP-lag attack should
  be, and are caught 99.4% of the time even when no UDP-lag was seen in training. The "hard UDP-lag" result in the
  tables above is a result on SYN-flood traffic.
- **The SYN flood is harder than it looked.** With all its flows labelled SYN, an unseen SYN flood is caught 18.1%
  of the time, not 38.7%. Before relabelling, UDP-lag flows that are really SYN flows were in the training data
  of the SYN fold. "All attacks" for attack type unseen drops from 89.6% to 85.4% because the hardest fold is now
  larger.
- **"Later in the day" doesn't change overall** (43.3%): the same flows are tested, only their labels move.
- The default labels stay unchanged (`configs/evaluation.toml`). The option is there for anyone who prefers the
  corrected labels. Commands: `ddos-detect evaluate --data data/01-12-samples --config configs/label_check_off.toml
  --out results/v2/label_check/off`, the same with `configs/label_check.toml` and `--out results/v2/label_check/on`,
  then `python scripts/label_check_table.py`. Each run takes about 8.5 minutes on the Mac.

## Per-destination context features

Each flow gets five features describing the flows its destination received in the 1 s and 10 s before it
started: counts, distinct source ports and IPs, and the share starting with a SYN (`src/ddos_detection/context.py`).
They are computed from all 50,063,112 flows of day 01-12, not only the sample, and from earlier flows only. The
grid ran for `hgb` with and without them (`configs/context.toml`; results in `results/v2/context/evaluation/`).

| | Attack flows caught, behavioural | behavioural + context | Benign flagged, behavioural | behavioural + context |
| --- | ---: | ---: | ---: | ---: |
| Random split | 90.1% | 99.98% | 4 of 11,373 | 14 of 11,373 |
| Attack type unseen | 89.6% | 99.97% | at most 1 of 17,059 per fold | at most 20 of 17,059 per fold |
| Later in the day | 43.3% | 99.7% | 25 of 29,344 | 13 of 29,344 |

Per attack type, the flows that per-flow features can't separate become separable. Unseen, SYN goes from
38.7% to 100.0%, UDP-lag from 54.2% to 99.9% and WebDDoS from 4.1% to 90.0%. Later in the day, SYN goes from
9.8% to 100.0%.

**Don't read this as "DDoS solved".** The lab makes rate features easy:

- every attack hits one victim, 192.168.50.1, at tens of thousands of flows per 10 s (median 64,861 before a SYN
  flow), while the median benign flow's destination received 4 flows in the 10 s before it
  ([context_profile.csv](../results/v2/context/context_profile.csv)). WebDDoS is the exception (median 11);
- almost every attack flow comes from one source IP, 172.16.0.5, so the distinct-source feature carries no
  information here.
  A real reflection attack comes from thousands of reflectors, and a real SYN flood often from spoofed sources;
- in the lab, benign traffic never reaches the rates attacks do. A busy server on a real network can.

The cost shows in benign false alarms when the attack type is unseen. The threshold is still set at 0.1% of
validation benign flows, but up to 20 of 17,059 test benign flows are flagged in a fold, against at most 1
without context. At the busiest benign destinations, the DNS resolvers, nothing got worse
([busiest_benign.md](../results/v2/context/busiest_benign.md)): later in the day, 4.2.2.4 had 2 of 9,119 flows
flagged without context and 0 with it, and 8.8.8.8 had 0 of 2,197 either way. Benign flows flagged with context
are at lab hosts (192.168.50.8, .6), not at the resolvers.

**Live and offline values.** Live, a flow's context is computed when it finishes, from flows that have already
finished, so a flow that is still open is missed. `ddos-detect context compare` replays a capture through the live
pipeline and computes the offline values for the same flows. On two original CIC-DDoS2019 PCAP files
([live_vs_offline_cic_pcaps.json](../results/v2/context/live_vs_offline_cic_pcaps.json)):

| | `SAT-01-12-2018_0` (79 min, mostly benign) | `SAT-01-12-2018_050` (3 s of NTP attack) |
| --- | ---: | ---: |
| Flows (live, 5 s idle emission) | 22,532 | 6,323 |
| `ctx_flows_10s` identical live and offline | 84.8% | 99.98% |
| Mean / largest difference in `ctx_flows_10s` | 0.41 / 26 flows | 0.64 / 4,063 flows |
| `ctx_syn_share_10s` identical | 91.7% | 99.98% |

Live values are never higher than offline ones. In benign traffic they are often a few flows lower, because
long-lived connections to the same server are still open. In the attack file, all but one flow agree; that one flow's
live context misses 4,063 attack flows that were still open when it finished. A model trained on offline values
therefore sees slightly lower context live. That is one more reason the shipped model doesn't use these features
yet. Replaying both files with context took 11 min 41 s on the Mac. On the 14 small fixture captures (141 flows),
91.5% agree ([live_vs_offline_fixtures.json](../results/v2/context/live_vs_offline_fixtures.json)).

The shipped detector (`models/hgb_behavioural_01-12`) is unchanged: context features are not used in it until they
have been checked on real traffic (phase 2b) and on a CIC PCAP replay.

Commands: `ddos-detect context build data/01-12 --work work/context` (3 min 20 s on the Mac),
`ddos-detect context augment --samples data/01-12-samples --out data/01-12-samples-context` (34 s),
`ddos-detect evaluate --data data/01-12-samples-context --config configs/context.toml --out results/v2/context/evaluation`
(3 min 19 s), `python scripts/context_report.py --data data/01-12-samples-context --out results/v2/context` (29 s).

## Second day: trained on 01-12, tested on 03-11

The dataset's other capture day, 03-11 (7 files, 20,364,525 flows, registered with SHA-256), was sampled the same
way (K = 20,000; 268,769 rows). Models were trained on day 01-12, with the threshold set on day 01-12 validation
benign flows, and tested on every flow of day 03-11 (`configs/cross_day.toml`, results in
[`results/v2/cross_day/`](../results/v2/cross_day/)):

| Model, features | Attack flows caught | Portmap (never seen) | SYN | UDP-lag | Benign flagged on 03-11 |
| --- | ---: | ---: | ---: | ---: | ---: |
| hgb, behavioural | 99.4% | 99.9% | 96.9% | 98.6% | 3,451 of 56,965 (6.06%) |
| hgb, behavioural + context | 99.9% | 99.9% | 99.9% | 98.1% | 360 (0.63%) |
| logreg, behavioural | 99.8% | 99.9% | 99.6% | 92.0% | 220 (0.39%) |
| rf_v1, behavioural | 99.9% | 99.9% | 99.9% | 92.8% | 4,771 (8.38%) |
| "every packet carried payload" rule | 52.7% | 0.7% | 0.0% | 91.0% | 2 (0.004%) |

- **Attacks transfer between days.** The three models catch every attack type of day 03-11 92-100% of the time, including Portmap,
  which doesn't occur on day 01-12. Day 03-11's attacks are easier than day 01-12's: none of its attack flows is
  identical to a benign flow ([data card](data_card.md), finding 11).
- **The false-alarm budget does not transfer.** The threshold was set so that 0.07% of day 01-12 validation benign
  flows are flagged, but 6.06% of day 03-11 benign flows are flagged with hgb (8.5% of benign TCP flows: 3,370 of
  39,691). The other day's benign traffic differs from the training day's enough to move the threshold by two
  orders of magnitude. Context features cut this to 0.63%, and the linear model stays at 0.39%. A detector
  deployed on a new network needs its threshold set on that network's traffic, which is what phase 2b starts to do.
- The UDP-lag numbers are on 1,873 flows. On this day the file `UDPLag.csv` is mostly Syn (606,749 flows) and UDP
  (112,475).

Command: `ddos-detect evaluate --data data/01-12-samples-context data/03-11-samples-context --config
configs/cross_day.toml --out results/v2/cross_day` (4 min 12 s). The context columns for day 03-11 come from
`ddos-detect context build data/03-11 --day 03-11` (6 min 27 s) and `context augment` (2 min 39 s).

## Caveats

- One lab testbed. Day 03-11 is tested as a second day (above); other datasets are not tested yet.
- Benign traffic is the lab's generated traffic; real-network false-alarm rates are unknown until the detector
  is run on real traffic (roadmap, phase 2).
- Per-flow rates use a 20,000-flow sample per attack label; Wilson 95% intervals are in
  `results/v2/evaluation/detection.csv`. With 20,000 flows the interval is at most about +/-0.7 points.

## Reproduce

```bash
ddos-detect sample run  <CSV-01-12 folder> work/segments --day 01-12 --k 20000 --budget 1e9 --parallel 4
ddos-detect sample merge <CSV-01-12 folder> work/segments data/01-12-samples --day 01-12 --k 20000
ddos-detect evaluate --data data/01-12-samples --config configs/evaluation.toml --out results/v2/evaluation
```

The full grid takes about 75 minutes on 2 CPU cores.
