# DDoS detection on network flows: a two-page summary

GEETANSH-9, December 2026. Code, data card and every result:
<https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML->

## The problem

A DDoS attack floods a server with traffic until it stops serving real users. Network operators see traffic as
*flows*: one record per conversation between two addresses and ports, with counts, sizes and timings. The goal is
to look at flows as they finish and decide which ones belong to an attack, quickly enough to act and with few
enough false alarms that someone will still read the alerts.

The project uses CIC-DDoS2019, a public dataset from the Canadian Institute for Cybersecurity. It has two days of
lab traffic, 70 million labelled flows across 13 attack types, plus the original packet captures.

## What v1 got wrong

v1 was a random forest on 23 features that reported **99.9% accuracy**. An audit on the full dataset
([audit](audit_v1.md)) found that the number measured something else:

- It trained on 4,680 rows from 4 of 11 files. 99.8% of its attack rows were UDP and 85.9% of its benign rows TCP,
  so one feature, the smallest packet size, scored 99.8% on its own.
- It caught **0 of 20,000 SYN-flood flows** and 0 of 439 WebDDoS flows. Every SYN and WebDDoS flow contains a
  packet without payload, as 62% of benign flows do and no reflection-attack flow does, so the model had learnt
  "a packet without payload means benign".
- Its features included ports and TCP window sizes, which recognise the lab's attacker machine, not attacks.
- Its live detector computed features differently from training, logged one flow 11,441 times, and its saved
  model changed its scores in newer scikit-learn.

## What the data showed

Before building v2, I profiled the data itself ([data card](data_card.md)). Each finding has a check in code and
a number in `results/`:

- **Corrupt columns.** For UDP flows the header-length columns are wrong; 8,650 sampled flows contain the lab
  server's address read as a 32-bit integer.
- **Permuted flags.** The eight TCP flag columns are in Java `HashMap` order and count only the first packet: the
  column named "ACK Flag Count" holds the SYN flag. I found this by building the original Java tool and comparing.
- **Mislabelled attacks.** Most flows labelled UDP-lag are TCP flows that start with SYN, at the time of the SYN
  flood.
- **Indistinguishable flows.** 74.5% of SYN-flood flows have exactly the same 59 behavioural features as some
  benign flow. No per-flow model can separate them.
- **Leakage.** 65% of random-split test flows have an exact copy in the training set, so a random split flatters
  any model.

## What v2 does

**An honest evaluation.** Every model is scored at a fixed false-alarm budget (0.1% of validation benign flows)
under four protocols: random split, attack type never seen in training, trained on the morning and
tested on the afternoon, and trained on one day and tested on the other. Results are reported per attack type with intervals.
With 59 behavioural features and gradient boosting, 90.1% of attack flows are caught on a random split, 89.6% when
the attack type is new, and only 43.3% later in the day ([evaluation](evaluation.md)).

**Features across flows.** Since SYN floods can't be seen one flow at a time, v2 adds five features describing
what each flow's destination received in the previous 1 and 10 seconds. These are computed from all 50 million
flows of the day, using earlier flows only. Attacks caught later in the day rise from 43.3% to 99.7%; unseen SYN
floods from 38.7% to 100%. In the same evaluation, I wrote down why this is easier in the lab than on a real
network: one attacker, one victim, and benign traffic that never comes close to attack rates.

**A second day.** Trained on day 1 and tested on day 2, 99.4% of attack flows are caught, including 99.9% of
Portmap, an attack type that occurs only on day 2. But the threshold set on day 1 flags 6.06% of day 2's benign
flows instead of 0.07%. Context features bring that to 0.63%. The lesson: attacks transfer, false-alarm budgets
don't, and a deployed detector needs calibrating on its own network.

**A feature extractor that matches the dataset.** v2 includes a Python port of CICFlowMeter, the tool that made
the dataset. It is checked against the original Java code on 14 captures in CI. I also ran it on the dataset's own
packet captures and matched its flows to the published CSV rows: 0 of 22,054 TCP and UDP flows differ in any
behavioural feature ([feature parity](feature_parity.md)).

**A pipeline that reports incidents.** Live or from a capture file, flows are scored as they finish and grouped
into one incident per victim, which opens and closes. A dashboard shows them ([demo](demo.md)). Replaying a 3-second
slice of the NTP attack gives one incident: 6,313 of 6,323 flows flagged, peak 147,477 packets per second.

**Engineering.**
- The saved model stores its library versions, threshold and a self-check that refuses to load if scores drift.
- 110 tests run on real flows and real captures, never invented data, on Python 3.10-3.13, plus a Docker build.
- The sampler streams 22 GB of CSVs in a few minutes and can resume.
- Every dataset file is pinned by SHA-256.
- The main evaluation was reproduced from the raw files on a second machine.

## What is next

Measuring false alarms on real traffic from outside the lab, and setting the threshold on it, is the remaining
open question. The roadmap lists it with the other limitations ([README](../README.md#limitations)).
