# Uplift log

2026-12-22 | Setup S0 | main | clone at ~/code/ddos-detection, on main, docs/RUNBOOK.md only untracked file (identical to the Downloads copy) | -
2026-12-22 | Setup S1 | main | git 2.50.1, gh 2.108.0, Python 3.12.11, Java 21.0.6 present; BLOCKED: gh not logged in | -
2026-12-22 | Setup S2 | main | Desktop folder readable, bundle present | -
2026-12-22 | Setup S3 | v2-upgrade | v2-upgrade not on GitHub; bundle verified, fetched, 7 commits above a37de84, head ee1333f | -
2026-12-22 | Setup S4 | v2-upgrade | email already set; repo-local user.name set to GEETANSH-9 to match project commits | -
2026-12-22 | Setup S5 | v2-upgrade | venv (3.12.11) created, 70 tests pass, ruff clean (numpy 2.5.5, pandas 3.1.2, scikit-learn 1.10.0, ruff 0.17.8) | -
2026-12-22 | Setup S6 | v2-upgrade | data/01-12 symlinked, sample extracted (22 files), data/ and work/ ignored | -
2026-12-22 | Setup S7 | v2-upgrade | log started | docs/uplift-log.md
2026-12-22 | Phase 0 step 1 | v2-upgrade | 7 commits above main, 70 tests pass, ruff clean | -
2026-12-22 | Phase 0 step 2 | v2-upgrade | ~/Desktop/ImprovedDDOS read: commit edddde0 (2026-07-17) changes 5caputerdanalazed.py and requirements.txt; 5 files not in legacy/v1; listed as follow-ups | -
2026-12-22 | Phase 0 step 3 | v2-upgrade | pandas>=2.1 (241dfde); report --profile + tests, 72 pass (ace07b7) | -
2026-12-22 | Phase 0 step 4 | v2-upgrade | CLAUDE.md, .claude/settings.json, PR template, runbook, log committed; CLAUDE.local.md ignored | -
2026-12-22 | Phase 0 step 5 | v2-upgrade | BLOCKED: gh not logged in; branch not pushed, PR body ready in work/pr-body.md | -
2026-12-22 | Phase 1 step 1-3 | phase-1/reproduce-on-mac | started verify-data + sample rebuild and evaluation in background | work/logs/
2026-12-22 | Phase 1 step 4 | phase-1/reproduce-on-mac | load_detector self-check passes on scikit-learn 1.10.0 (saved with 1.9.1); no retrain | -
2026-12-22 | Phase 2a | - | BLOCKED: waiting for a day 01-12 PCAP in ~/Desktop/CIC-DDoS2019/PCAP-01-12/ | -
2026-12-22 | Phase 2b | - | BLOCKED: waiting for ~/Desktop/normal-traffic.pcap | -
2026-12-22 | Phase 3b | - | BLOCKED: waiting for ~/Desktop/CIC-DDoS2019/CSV-03-11/ | -
2026-12-22 | Phase 1 step 1 | phase-1/reproduce-on-mac | verify-data: all 11 CSVs match registered size and SHA-256 (42 s) | work/logs/verify-data.log
2026-12-22 | Phase 1 step 2 | phase-1/reproduce-on-mac | sample rebuilt from raw CSVs (run 88 s, merge 4 s); all 11 *.sample.csv SHA-256 identical to transferred sample and model card | work/logs/sample-rebuild.log
2026-12-22 | Phase 1 step 3 | phase-1/reproduce-on-mac | evaluation re-run in 11 min 26 s: 132/145 rows identical attack recall, 1 row > 0.5 pt (loao NTP rf_v1 59.2 -> 57.9%; sklearn 1.10.0 vs 1.9.1) | results/v2/reproduce_macos/comparison.md
2026-12-22 | Phase 1 step 5 | phase-1/reproduce-on-mac | lock file written, README "Reproducing" section added | requirements/lock-py312-macos.txt
2026-12-22 | Phase 1 step 6 | phase-1/reproduce-on-mac | make reference (Java 21.0.6): all 14 captures match, 28 s | work/logs/reference.log
2026-12-22 | Phase 2c | phase-2c/incident-dashboard | dashboard + flagged events + tests (81 pass); page served 200 headless; stacked on phase-1; not pushed (gh login) | -
2026-12-22 | Phase 3c | phase-3c/label-check | relabel option, configs, comparison script; on/off runs started in background | work/logs/label-check*.log
2026-12-22 | Phase 3a | phase-3a/context-features | context.py (offline index + live), CLI, feature set, report script, tests (99 pass); full-CSV build waits for free memory | -
2026-12-22 | Phase 3c | phase-3c/label-check | on/off runs done (8.5 min each); 17,328 flows relabelled; UDP-lag unseen 54.2 -> 99.4%, SYN 38.7 -> 18.1%; documented | results/v2/label_check/on/comparison.md
2026-12-22 | Phase 3a | phase-3a/context-features | index of 50,063,112 flows built (3 min 20 s), sample augmented, grid run: later in the day 43.3 -> 99.7%, unseen benign worst fold 1 -> 20 of 17,059; shipped model unchanged; 98 tests pass | results/v2/context/
2026-12-22 | Phase 3a | phase-3a/context-features | live vs offline only on 14 small fixture captures; real replay waits for the 2a PCAP | results/v2/context/live_vs_offline_fixtures.json
2026-12-22 | Phase 0 step 5 | v2-upgrade | BLOCKED: push refused, gh token lacks the workflow scope (needed for .github/workflows/ci.yml) | -
2026-12-23 | Setup | - | user provided PCAP-01-12_0-0249 (250 files, 47 GB) and a second copy of CSV-01-12; CSV-03-11 still missing | -
2026-12-23 | Phase 2a | phase-2a/cic-pcap-parity | parity command + tests (104 pass); SAT-01-12-2018_0: 99.7% matched, min behavioural 99.85%; _050 (NTP attack): 99.9%, 99.98%; all TCP/UDP flows equal | results/v2/parity/
2026-12-23 | Phase 2a | - | DECISION NEEDED (user): 24 protocol-0 (ICMP) flows grouped differently from the CSVs; extractor unchanged | docs/feature_parity.md
2026-12-23 | Phase 0 step 5 | - | BLOCKED: gh token still lacks workflow scope; device-flow page offers no workflow permission; asked user for a classic PAT via gh auth login --with-token | -
2026-12-23 | Phase 0 step 5-7 | v2-upgrade | user added workflow scope; pushed, PR #1 opened, CI green on first run (3.10/3.12/3.13 + java-reference), marked ready | https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-/pull/1
2026-12-23 | Phase 1 step 7 | phase-1/reproduce-on-mac | pushed, stacked PR #2, CI green, ready | https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-/pull/2
2026-12-23 | Phase 2c | phase-2c/incident-dashboard | pushed, stacked PR #3, CI green, ready | https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-/pull/3
2026-12-23 | Phase 3c | phase-3c/label-check | pushed, stacked PR #4, CI green, ready | https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-/pull/4
2026-12-23 | Phase 3a | phase-3a/context-features | pushed, stacked PR #5, CI green, ready | https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-/pull/5
2026-12-23 | Phase 2a | phase-2a/cic-pcap-parity | pushed, stacked PR #6, CI green (104 tests), ready; ICMP decision asked in PR | https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-/pull/6
2026-12-23 | Phase 3b | phase-3b/day-03-11 | user provided 03-11 (as ~/Desktop/CIC-DDoS2019/03-11); registered 7 files, 20,364,525 flows; sampled (268,769 rows); profiled; cross_day: 99.4% attacks, Portmap 99.9%, benign 6.06% (context 0.63%); 110 tests pass | results/v2/cross_day/
2026-12-23 | Phase 3b | phase-3b/day-03-11 | pushed, stacked PR #7, CI green, ready | https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-/pull/7
2026-12-25 | Phase 4 | phase-4/presentation | Dockerfile + CI docker job (built and replayed locally, Docker 29.6.2); registered PCAP _0200; demo replays in results/v2/demo; docs/demo.md, docs/writeup.md, README (phases 2-3 results, diagram, limitations, docs index, 110 tests); waiting on user: screen recording, screenshot, 2b capture; release only on user's say | results/v2/demo/
2026-12-25 | Phase 4 | phase-4/presentation | stacked PR #8, CI green incl. docker job, ready | https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-/pull/8
