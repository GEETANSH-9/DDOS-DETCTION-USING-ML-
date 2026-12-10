# DDoS detection on network flows

[![ci](https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-/actions/workflows/ci.yml/badge.svg)](https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-/actions/workflows/ci.yml)

Flow-based DDoS detection trained and tested on the CIC-DDoS2019 dataset, with an evaluation that does not
flatter the model, a feature extractor that computes live features exactly as the dataset's tool did, and a live
pipeline that reports incidents instead of floods of alerts.

v1 of this project reported 99.9% accuracy. An audit on the full dataset showed that the number came from features
that identify the lab's machines, and that v1 missed every SYN-flood flow ([audit](docs/audit_v1.md)). v2 is the
rebuild.

```mermaid
flowchart LR
    P[pcap file or network interface] --> D[packet decoder]
    D --> F[CICFlowMeter-compatible flows]
    F --> M[detector: gradient boosting on 59 behavioural features]
    M --> I[incidents per destination]
    C[CIC-DDoS2019 CSVs] --> S[sampler] --> E[evaluation protocols] --> M
```

## Results

Day 01-12 of CIC-DDoS2019 (50 million flows; a 277,302-flow sample keeps every benign flow and 20,000 flows per
attack type). Every number is at a fixed budget of 0.1% false alarms on validation benign traffic.

| Evaluation | Attack flows caught | Worst attack type | Benign flows flagged |
| --- | ---: | --- | --- |
| Random split (v1's method) | 90.1% | SYN 39.5% | 4 of 11,373 |
| Attack type never seen in training | 89.6% | WebDDoS 4.6% | at most 1 of 17,059 per fold |
| Trained on the morning, tested on the afternoon | 43.3% | SYN 9.8% | 25 of 29,344 |

- Reflection and UDP floods are caught at 97-100% even when their type was never in training.
- SYN floods, UDP-lag and WebDDoS are not detectable flow by flow: 74.5% of SYN-flood flows have exactly the
  same features as a benign flow. That is a property of the data, not a tuning problem, and it is why the next
  phase adds features across flows.
- With v1's features both tree models catch 100% of attack flows of every type, seen or unseen, because ports,
  direction and window sizes recognise the attacker's machine. The same features make v1's random forest flag
  up to 464 of 17,059 later benign flows.

![Attack flows flagged per attack type](results/v2/fig_recall_random_vs_unseen.png)

Details: [evaluation](docs/evaluation.md), [model card](docs/model_card.md).

## What was found in the dataset

- The header-length columns are corrupt for UDP flows; 8,650 sampled flows contain the address 192.168.50.1
  read as a 32-bit number.
- The eight TCP flag columns are permuted (Java `HashMap` order) and count only a flow's first packet: the
  column named "ACK Flag Count" holds the SYN flag.
- Most flows labelled UDP-lag are TCP flows that start with SYN, at the time of the SYN flood; they are very
  likely mislabelled.
- 65% of random-split test flows have an exact copy in the training set (in the 59 behavioural features).

Each finding, with the check behind it: [data card](docs/data_card.md).

## v1 and v2

| | v1 | v2 |
| --- | --- | --- |
| Training data | 4 of 11 files, 4,680 rows after filtering | all 11 files, 277,302 flows |
| Features | 23, including ports, direction and window size | 59 behavioural; identifiers and corrupt columns removed |
| Evaluation | random split, accuracy | 4 protocols, per-attack rates with intervals, false alarms per protocol |
| Live features | computed differently from training | CICFlowMeter-compatible, checked against its Java code |
| Alerts | one line per flow, re-logged on every refresh | one record per incident and destination |
| Saved model | pickle that silently changed scores in newer scikit-learn | versions, threshold and a self-check stored with it |
| Tests | none | 70 tests on real flows and real captures, CI |

## Quick start

```bash
pip install -e ".[dev]"
pytest

# score flows from a capture file
ddos-detect extract capture.pcap --out flows.csv
ddos-detect score --model models/hgb_behavioural_01-12 flows.csv --out scored.csv
ddos-detect replay capture.pcap --model models/hgb_behavioural_01-12 --out incidents.jsonl

# reproduce the evaluation (needs the day 01-12 CSVs from UNB, about 22 GB)
ddos-detect verify-data <CSV-01-12 folder>
make sample DATA=<CSV-01-12 folder>
make evaluate report train
```

`ddos-detect sniff en0 --model ...` captures live traffic (needs `pip install scapy` and root).

## Layout

```
src/ddos_detection/
  sampling.py       resumable sampler for the 22 GB of CSVs (standard library only)
  schema.py         feature sets and why each column is in or out
  protocols.py      random, unseen-attack, temporal, file and cross-day splits
  evaluate.py       runs protocols x models x feature sets
  train.py, model_io.py   training and safe saving/loading
  flowmeter/        pcap reader and CICFlowMeter-compatible flow features
  live.py           live/replay pipeline and incidents
configs/            evaluation grid
results/v2/         evaluation outputs, data profile, figures
models/             trained detector and its card
tools/cicflowmeter_reference/   builds CICFlowMeter's Java code to check the extractor against
legacy/v1/          the original scripts, unchanged
```

## Roadmap

Phase 1 (evaluation and retrained detector) is done; phase 2 (live features) is under way. Next: parity on the
dataset's own PCAPs, false alarms on real traffic, and per-destination features for the attacks that per-flow
detection cannot see. See [docs/roadmap.md](docs/roadmap.md).

## Data and citation

CIC-DDoS2019, Canadian Institute for Cybersecurity: <https://www.unb.ca/cic/datasets/ddos-2019.html>.
Iman Sharafaldin, Arash Habibi Lashkari, Saqib Hakak and Ali A. Ghorbani, "Developing Realistic Distributed
Denial of Service (DDoS) Attack Dataset and Taxonomy", IEEE 53rd International Carnahan Conference on Security
Technology, 2019. Test captures in `tests/fixtures/pcap` come from tcpdump's test suite (BSD licence).
