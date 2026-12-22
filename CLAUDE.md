# DDoS detection on network flows: working rules

## What this repo is
Flow-based DDoS detection on CIC-DDoS2019. Package in src/ddos_detection, CLI `ddos-detect`.
Current work: carry out docs/RUNBOOK.md end to end. Progress log: docs/uplift-log.md (resume from it).
Background: README.md and docs/*.md.

## Commands
- Environment: `source .venv/bin/activate` (Python 3.12). Install: `pip install -e ".[dev]"`
- Lint: `ruff check src tests tools`   Tests: `pytest -q`   Both: `make lint test`
- Evaluate: `make evaluate SAMPLES=data/01-12-samples` (30-75 min)   Report: `make report`
- Train: `make train SAMPLES=data/01-12-samples`
- Java reference check: `make reference` (needs Java 21)

## Data (never commit any of it)
- data/01-12 -> the 11 CIC-DDoS2019 day 01-12 CSVs (22.3 GB). Never load a whole file into pandas;
  use `ddos-detect sample`, which streams and can resume.
- data/01-12-samples: the 277,302-flow sample. data/, work/ and captures are gitignored.
- Captures of the user's own traffic never leave the machine: commit only aggregate counts, never
  IP addresses, hostnames or payloads from them.

## Hard rules
1. Real data only. Never generate, simulate or invent flows, packets, labels or results. If data is
   missing, tell the user exactly what to download and where to put it, and work on another phase.
2. Never push to main, never force-push, never merge a PR, never delete branches on GitHub.
   Work on the branch named in docs/RUNBOOK.md; open PRs as drafts with `gh pr create --draft`.
3. Never run sudo, and never ask for or handle passwords or tokens. The user runs sudo commands.
4. Every number written into README.md or docs/ must come from a file under results/ that a committed
   command produced. Put the command in the PR description.
5. Do not change the extractor's feature rules without evidence (CICFlowMeter source or the CSVs)
   and the user's agreement, and keep tests/test_flowmeter.py (the Java reference comparison) passing.
6. Saved models: keep the self-check in model_io.load_detector. If it fails, retrain; never disable it.
7. Wait for the user only at the hard stops listed in docs/RUNBOOK.md. Otherwise decide, write the
   decision in the PR, and continue.

## Conventions
- Small commits, one logical change each. Subject in the imperative, at most 72 characters. Body: why,
  which data, which numbers changed, how it was checked. Results commits separate from code commits.
- One phase per branch and PR. If the previous phase's PR is not merged, branch from its branch, open
  the PR against it, and start the description with "Stacked on #<number>".
- New behaviour needs tests on real data: tests/fixtures/day1 (CIC flows) or tests/fixtures/pcap (real
  captures). Hand-made bytes only for error handling (truncated files and the like), and named so.
- Jobs longer than about five minutes run in the background with a log in work/logs/.
- Code must work on Python 3.10+. Ruff rules are in pyproject.toml; line length 120.
- Before marking a PR ready: `make lint test` passes, CI is green, docs, docs/roadmap.md and
  docs/uplift-log.md updated.
