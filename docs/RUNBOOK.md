# Runbook: uplift the DDoS detection project with Claude Code

Dec 18, 2026 · @Geetansh Pasrija

## For you: the only things you do

Everything else in this runbook is for Claude Code. You do five things.

**1. Start it (once, in Terminal).** Export this doc as Markdown first; the commands assume it is saved as `~/Downloads/RUNBOOK.md`.

```bash
curl -fsSL https://claude.ai/install.sh | bash      # Claude Code, if not installed yet
brew install gh && gh auth login                    # GitHub.com, HTTPS, log in with a web browser
mkdir -p ~/code ~/Desktop/CIC-DDoS2019 && cd ~/code
git clone https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-.git ddos-detection
mkdir -p ddos-detection/docs && cp ~/Downloads/RUNBOOK.md ddos-detection/docs/RUNBOOK.md
cd ddos-detection
claude --add-dir "$HOME/Desktop/ImprovedDDOS copy" --add-dir "$HOME/Desktop/CIC-DDoS2019"
```

Then type: `Read docs/RUNBOOK.md and execute it end to end.`

**2. Answer when Claude Code stops.** It stops only for logins, downloads, `sudo` commands, GitHub settings and releases, and tells you exactly what to do.

**3. Provide the data it asks for**, whenever you have time. Claude Code keeps working on other phases meanwhile:

- one PCAP file of day 01-12, and the CSV-03-11 folder, from the CIC-DDoS2019 site, saved under `~/Desktop/CIC-DDoS2019/`;
- an hour or two of your own normal traffic, recorded with one `sudo tcpdump` command that it gives you.

**4. Review and merge the pull requests** on GitHub, oldest first. Each PR description says what changed, which data was used and how it was checked.

**5. Say when to release.** Claude Code never creates a release, renames the repository or changes GitHub settings without your yes.

If you saved this file somewhere else, for example in the Desktop data folder, Claude Code’s first setup step notices, prepares `~/code/ddos-detection` and asks you to restart it there.

## Instructions for Claude Code

You are Claude Code, running on Geetansh’s Mac inside the repository of his DDoS detection project. He wants you to carry out this whole runbook from start to finish, using as little of his time as possible. This file is your complete brief: you do not have the conversation in which it was written. Background is in `README.md` and `docs/` on the `v2-upgrade` branch, which Setup puts in place.

**How to work**

1. Do “Setup (Claude Code)” first. Then do the phases in this order: 0, 1, 2a, 2b, 2c, 3a, 3b, 3c, 4. Phase 3d is optional: skip it unless the user asks for it.
2. For every step: do it, check that it worked, and record it in `docs/uplift-log.md` (format below). Commit as described in “Commits and pull requests”.
3. Decide routine questions yourself (names, small design choices, how to fix a failing test) and explain each decision in the PR. Never ask the user something you can find out from the repo, the data or the docs.
4. Wait for the user only at the hard stops listed below. When you stop, say exactly what you need, with commands they can copy. Then continue with any later phase whose prerequisites are met, and come back to the blocked one when the user has answered.
5. Run anything that takes more than about five minutes (sampling, the evaluation grid, hashing 22 GB, the context pass in 3a) in the background, with a log in `work/logs/<name>.log`, and check on it until it ends. Never let a long job block the session.
6. One phase, one branch, one PR. If the previous phase’s PR is not merged yet, branch from the previous phase’s branch and open the PR against that branch (a stacked PR), with “Stacked on #\<number>” as the first line of its description. Never merge a PR: the user merges.
7. Before moving on from a phase, check every item of “Definition of done”.
8. If the session restarts, resume by reading `CLAUDE.md`, this file and `docs/uplift-log.md`, then running `git status`, `git branch -a` and `gh pr list --state all`. Carry on from the first step that is not logged as done.

**Hard stops: the only reasons to wait for the user**

- A login, password, token or `sudo` command is needed: the GitHub login, installing Homebrew, recording a capture of the user’s traffic.
- A download is needed: a CIC-DDoS2019 PCAP (2a), a capture of the user’s traffic (2b), CSV-03-11 (3b), other datasets (3d).
- The raw CIC CSVs fail the checksum check (Phase 1, step 1).
- The evidence in 2a points to a change in the extractor’s feature rules. Do not make the change; report the evidence and wait for the user’s decision on that point, while continuing with other phases.
- A GitHub setting, a repository rename or a release.

A finished PR (CI green, marked ready) is not a stop: tell the user it is ready to review, then start the next phase stacked on it.

**Progress log: `docs/uplift-log.md`**

Create it during Setup, commit it in Phase 0, and keep it current on every phase branch. One line per finished or blocked step, newest at the bottom, in the form date | phase and step | branch | what happened | link or file:

```text
2026-12-19 | Setup S5 | v2-upgrade | venv created, 70 tests pass | -
2026-12-19 | Phase 0 step 5 | v2-upgrade | pushed branch, opened draft PR #1 | https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-/pull/1
2026-12-19 | Phase 2a | - | BLOCKED: waiting for a day 01-12 PCAP from the user | -
```

**What the user provides, and how you check for it**

| Needed for | What | How you check | If it is missing |
| --- | --- | --- | --- |
| Setup | GitHub login | `gh auth status` succeeds | Hard stop: ask the user to run `gh auth login` in a separate Terminal window |
| Setup | Access to `~/Desktop/ImprovedDDOS copy` | `ls "$HOME/Desktop/ImprovedDDOS copy/honest_eval/v2"` lists `ddos-v2-upgrade.bundle` | Hard stop: ask the user to restart you with the command in “For you” (it adds the folder with `--add-dir`) |
| 2a | One CIC-DDoS2019 PCAP file of day 01-12 | a file under `~/Desktop/CIC-DDoS2019/PCAP-01-12/` that `ddos_detection.flowmeter.iter_packets` can read | Ask for it (instructions in 2a), log BLOCKED, move on |
| 2b | A capture of the user’s normal traffic | `~/Desktop/normal-traffic.pcap` exists and can be read | Ask for it (command in 2b), log BLOCKED, move on |
| 3b | CSV-03-11 | CSV files under `~/Desktop/CIC-DDoS2019/CSV-03-11/` | Ask for it (instructions in 3b), log BLOCKED, move on |

## Where the project stands on 18 Dec 2026

**Repository:** `github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-`. `main` is still v1 (commit `a37de84`, May 2026). The v2 work is on branch `v2-upgrade`: 7 commits on top of `main`, with all tests passing. That branch is **not on GitHub yet**. It exists only on the user’s Mac:

| Path on the Mac | What it is |
| --- | --- |
| `~/Desktop/ImprovedDDOS copy/honest_eval/v2/ddos-v2-upgrade.bundle` | the v2 branch with full git history (use this one) |
| `~/Desktop/ImprovedDDOS copy/honest_eval/v2/ddos-detection-v2/` | the same files without git history, for browsing |
| `~/Desktop/ImprovedDDOS copy/*.csv` | the 11 CIC-DDoS2019 day 01-12 CSVs, 22.3 GB |
| `~/Desktop/ImprovedDDOS copy/honest_eval/transfer/day1_full/day1_full_columns.tar.xz` | the 277,302-flow sample with all columns, 11.9 MB |
| `~/Desktop/ImprovedDDOS copy/honest_eval/` | the v1 audit scripts and results |
| `~/Desktop/ImprovedDDOS/` | an older local copy of v1, with a commit from July 2026 that is not on GitHub |

**What v2 contains** (all on `v2-upgrade`):

- `src/ddos_detection/`: the Python package and the `ddos-detect` command (sample, verify-data, profile, evaluate, report, train, score, extract, replay, sniff).
- `src/ddos_detection/flowmeter/`: a pure-Python flow extractor that computes features the way CICFlowMeter did. On 14 real captures it matches CICFlowMeter’s Java code on every feature, and its packet decoding matches tcpdump on 827 TCP and 201 UDP packets.
- `src/ddos_detection/live.py`: replay and live detection that reports one incident per destination.
- `results/v2/`: the evaluation (4 protocols, 3 models plus 2 baselines, 2 feature sets), the data profile and the figures.
- `models/hgb_behavioural_01-12/`: the trained detector, with its model card and a load-time self-check.
- `docs/`: the audit, data card, evaluation, model card, feature-parity notes and roadmap. `tools/cicflowmeter_reference/` builds the Java reference.
- 70 tests (`pytest`), lint (`ruff`) and a GitHub Actions workflow. CI has never run, because the branch was never pushed.

**Phase status**

| Phase | Status |
| --- | --- |
| 0. Publish v2 and open the first PR | not started |
| 1. Reproduce the results on the Mac | not started (done once, in the cloud) |
| 2a. Parity on a CIC-DDoS2019 PCAP | waiting for the user to download one PCAP file |
| 2b. False alarms on the user’s own traffic | waiting for the user to record a capture |
| 2c. Incident dashboard | ready to start |
| 3a. Per-destination context features | ready (uses the 11 CSVs already on the Mac) |
| 3b. Second day, 03-11 | waiting for the user to download CSV-03-11 |
| 3c. UDP-lag label check | ready to start |
| 3d. Other datasets | optional |
| 4. Presentation and release | after phases 2 and 3 |

**Known small issues**, fixed in Phase 0:

- `pyproject.toml` allows pandas 2.0, but `report.py` uses `DataFrame.map`, which needs pandas 2.1 or newer.
- `ddos-detect report` has no `--profile` option, so the second figure is only made through `make report`.
- CI has never run, so its first run may fail. The likeliest causes are a newer ruff release and the Python 3.10 job.

**Expected values**, for checking your work as you go:

| What | Expected | Where it is recorded |
| --- | --- | --- |
| Day 01-12 raw data | 11 CSV files, 50,063,112 flows, 56,863 of them benign | `src/ddos_detection/data/cic_ddos2019.json` |
| The sample | 277,302 rows: DrDoS\_DNS 23,402; DrDoS\_LDAP 21,612; DrDoS\_MSSQL 22,006; DrDoS\_NTP 34,365; DrDoS\_NetBIOS 21,707; DrDoS\_SNMP 21,507; DrDoS\_SSDP 20,763; DrDoS\_UDP 22,157; Syn 20,392; TFTP 45,247; UDPLag 24,144 | `data/01-12-samples/*.counts.json`; SHA-256 per file in `models/hgb_behavioural_01-12/model_card.json` |
| Tests | 70 passed | `pytest -q` |
| Extractor vs CICFlowMeter’s Java code | 140 flows (default timeouts) and 163 flows (short timeouts), every column equal | `tests/test_flowmeter.py` |
| Headline results, 0.1% false-alarm budget | random split 90.1%; attack type unseen 89.6%; later in the day 43.3% of attack flows caught | `results/v2/report.md`, `results/v2/evaluation/summary.csv` |
| Saved detector | threshold 0.0943; 8 of 11,373 validation benign flows flagged | `models/hgb_behavioural_01-12/model_card.json` |

## Setup (Claude Code)

Do these steps in order before Phase 0. Log each one in `docs/uplift-log.md`.

**Step 0. Find out where you are.** Run `pwd`, `git remote -v`, `git branch --show-current` and `git status --short`.

- Expected: a clone of `GEETANSH-9/DDOS-DETCTION-USING-ML-` (the URL’s letter case may differ), on `main`, with `docs/RUNBOOK.md` as the only untracked file. If the runbook sits somewhere else in the clone, for example as ./RUNBOOK.md, move it to docs/RUNBOOK.md. Then go on to S1.
- Anywhere else, for example `~/Desktop/ImprovedDDOS copy`, which holds 22 GB of data and an old git history: commit nothing there. Clone the repository to `~/code/ddos-detection` if that folder does not exist yet, copy this file to `~/code/ddos-detection/docs/RUNBOOK.md`, and hard stop: ask the user to restart you there with the last command in “For you”.

**S1. Tools.** Check `git --version`, `gh --version`, `gh auth status` and `python3.12 --version` (any Python from 3.10 to 3.13 works; prefer 3.12), and optionally `java -version` (21). Install anything missing with Homebrew: `brew install git gh python@3.12`, plus `brew install --cask temurin` for Java (optional). If Homebrew itself is missing, hard stop: installing it needs the user’s password. If `gh auth status` fails, hard stop: ask the user to run `gh auth login` in a separate Terminal window.

**S2. Access to the Desktop folder.** `ls "$HOME/Desktop/ImprovedDDOS copy/honest_eval/v2"` must list `ddos-v2-upgrade.bundle`. If access is refused, hard stop as described in the instructions table.

**S3. Bring in the v2 branch.**

```bash
B="$HOME/Desktop/ImprovedDDOS copy/honest_eval/v2/ddos-v2-upgrade.bundle"
git ls-remote origin v2-upgrade            # if this prints a commit, the branch is already on GitHub: use it instead
git bundle verify "$B"
git fetch "$B" v2-upgrade:v2-upgrade
git switch v2-upgrade
git log --oneline -8
```

Expected: 7 commits above `a37de84`, the newest being `ee1333f Report false alarms per fold for leave-one-attack-out`. `docs/RUNBOOK.md` stays untracked through the switch.

**S4. Git identity**, only if it is not set: `git config user.name "GEETANSH-9"` and `git config user.email "geetanshpasrija@yahoo.com"`, the identity on the project’s existing commits.

**S5. Python environment.**

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"
pytest -q
ruff check src tests tools
```

Expected: 70 tests pass and ruff reports no errors. If something fails here, find and fix the cause (it will most likely be a library version on macOS), commit the fix on `v2-upgrade` in Phase 0, and log it. In later commands, activate the venv first or call `.venv/bin/python` and `.venv/bin/ddos-detect` directly.

**S6. Data folders** (inside the repository and ignored by git):

```bash
mkdir -p data work/logs data/01-12-samples
ln -sfn "$HOME/Desktop/ImprovedDDOS copy" data/01-12
tar -xJf "$HOME/Desktop/ImprovedDDOS copy/honest_eval/transfer/day1_full/day1_full_columns.tar.xz" -C data/01-12-samples
ls data/01-12-samples | wc -l     # 22: eleven *.sample.csv and eleven *.counts.json
git status --short                # data/ and work/ must not appear
```

**S7. Start the log.** Create `docs/uplift-log.md` with the title “Uplift log” and one line for each setup step. Phase 0 commits it.

## Rules Claude Code follows: CLAUDE.md and settings

Claude Code reads a `CLAUDE.md` file at the root of the repository at the start of every session. Phase 0 adds the file below, word for word. Keep it under 200 lines. The runbook stays in `docs/RUNBOOK.md`, where Claude Code reads it when needed instead of loading it every session.

CLAUDE.md is guidance, and Claude can still decide a line doesn’t apply. Rules that must never be broken therefore also go into `.claude/settings.json` as deny rules, which Claude Code enforces in every permission mode.

**`CLAUDE.md`**

```markdown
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
```

**`.claude/settings.json`**

```json
{
  "permissions": {
    "deny": [
      "Bash(git push --force *)",
      "Bash(git push -f *)",
      "Bash(git push --force-with-lease *)",
      "Bash(git push origin main *)",
      "Bash(git push origin HEAD:main *)",
      "Bash(gh pr merge *)",
      "Bash(gh repo delete *)",
      "Bash(sudo *)"
    ],
    "ask": [
      "Bash(gh release create *)",
      "Bash(gh repo rename *)",
      "Bash(gh repo edit *)",
      "Bash(git reset --hard *)",
      "Bash(git clean *)",
      "Bash(rm -rf *)"
    ]
  }
}
```

These rules match a command as Claude Code writes it, so the same action written another way can slip past them. They are a safety net, not a security boundary. The branch protection offered in Phase 0, step 8, is the real guard for `main`.

## Phase 0: publish v2 and open the first pull request

**Branch:** `v2-upgrade` (already exists). **PR title:** “v2: honest evaluation, CICFlowMeter-compatible extractor, live incidents”, into `main`.

Steps for Claude Code:

1. **Check the starting point.** After Setup you are on `v2-upgrade`, `git log --oneline main..v2-upgrade` shows 7 commits, and `pytest -q` and `ruff check src tests tools` both pass. If anything fails, fix the cause in a commit on this branch and log it.
2. **Look at the older local copy, without copying anything.** Run `git -C ~/Desktop/ImprovedDDOS log --oneline -5` and `git -C ~/Desktop/ImprovedDDOS status --short`; if you can’t read that folder, skip this and say so. List any commit or changed file that is not already in `legacy/v1/` under “Not done / follow-ups” in the PR, so the user can decide later.
3. **Fix the known small issues,** one commit each:
   - In `pyproject.toml`, require `pandas>=2.1`, because `report.py` uses `DataFrame.map`.
   - Give `ddos-detect report` a `--profile PATH` option (default `results/v2/data_profile_01-12.json` when it exists) and pass it to `write_report`. Add a test that the command writes both figures from the committed results.
4. **Add the working files,** one commit: `CLAUDE.md` and `.claude/settings.json` exactly as in the previous section, `docs/RUNBOOK.md`, `docs/uplift-log.md`, and `.github/pull_request_template.md` from the “Commits and pull requests” section. Add `CLAUDE.local.md` to `.gitignore`.
5. **Push and open the PR as a draft:**

   ```bash
   git push -u origin v2-upgrade
   gh pr create --draft --base main --head v2-upgrade \
     --title "v2: honest evaluation, CICFlowMeter-compatible extractor, live incidents" \
     --body-file work/pr-body.md
   ```

   Write `work/pr-body.md` from the PR template. It summarises the 7 v2 commits and the Phase 0 commits, and includes the results table from README.md.
6. **Make CI green.** Run `gh pr checks --watch`. For each failing job, read its log (`gh run view <run id> --log-failed`), fix the cause in a new commit and push. Never skip or weaken a test, or lower lint rules, to get green. If a failure comes from the environment, for example a package that no longer supports Python 3.10, fix the cause (a version bound or a conditional dependency) and explain it in the PR.
7. **Mark it ready and tell the user.** Run `gh pr ready`, then give the user the PR link and a three-line summary. This is not a stop: start Phase 1, stacked on `v2-upgrade`.
8. **Offer branch protection (a GitHub setting, so ask first).** After the first CI run, ask the user once: “Shall I protect main so that it only accepts pull requests with green CI?” Only after a yes: read the exact check names from `gh pr checks`, then use `gh api` with GitHub’s branch-protection endpoint (`PUT /repos/GEETANSH-9/DDOS-DETCTION-USING-ML-/branches/main/protection`) to require a pull request and those checks. Carry on with other work while you wait for the answer.
9. **Rename the repository only if the user asks:** `gh repo rename ddos-detection` (an ask rule, so the user is asked to approve it). Then update the README badge URL and run `git remote set-url origin https://github.com/GEETANSH-9/ddos-detection.git`, in a follow-up PR. GitHub redirects the old URL.

**Done when** the PR is open, CI is green and the PR is marked ready. The user merges it; you don’t wait for that.

## Phase 1: reproduce the results on your Mac

**Branch:** `phase-1/reproduce-on-mac`, from `main`, or stacked on `v2-upgrade` if the Phase 0 PR is not merged yet. **PR title:** “Reproduce v2 results on macOS and lock dependency versions”.

Goal: show that the published numbers come out of the code on a second machine, starting from the raw CSVs.

1. **Verify the raw data.** Run `ddos-detect verify-data data/01-12 --day 01-12` in the background (log: `work/logs/verify-data.log`). All 11 files must match the registered sizes and SHA-256 hashes. If any file differs, hard stop: report which file, because every result depends on it.
2. **Rebuild the sample from the raw CSVs** into a new folder, in the background, leaving the transferred sample untouched:

   ```bash
   ddos-detect sample run   data/01-12 work/segments --day 01-12 --k 20000 --budget 1e9 --parallel 4
   ddos-detect sample merge data/01-12 work/segments work/01-12-samples-rebuilt --day 01-12 --k 20000
   ```

   Compare the SHA-256 (`shasum -a 256`) of each rebuilt `*.sample.csv` with the file in `data/01-12-samples/` and with the value under `training_data.files` in `models/hgb_behavioural_01-12/model_card.json`. They should be identical. If they are not, find out why (Python version, line endings), record the cause in the PR, and keep using the transferred sample.
3. **Re-run the evaluation and compare.** In the background (log: `work/logs/eval-mac.log`; 30-75 minutes), run `ddos-detect evaluate --data data/01-12-samples --config configs/evaluation.toml --out work/eval-mac`. Compare `attack_recall`, `benign_fpr` and `roc_auc` in `work/eval-mac/summary.csv` with `results/v2/evaluation/summary.csv`, row by row. With the same library versions they match exactly; with different versions, differences of up to 0.5 percentage points are acceptable. Put any larger difference in a table in the PR, with its likely cause.
4. **Check the saved model on this machine:** `python -c "from ddos_detection.model_io import load_detector; load_detector('models/hgb_behavioural_01-12')"`. If the self-check fails because scikit-learn differs, retrain with `make train SAMPLES=data/01-12-samples`, confirm that the new card’s validation numbers are close to the old ones, and commit the new model and card in a commit of their own.
5. **Lock the versions.** Write `requirements/lock-py312-macos.txt` with `pip freeze --exclude-editable`. Add a “Reproducing” section to README.md naming the Python version, the lock file and the commands above, with their run times on this Mac.
6. **Optional:** if Java 21 is installed, run `make reference`. Every capture must match.
7. **Commit, push and hand over.** Code and docs go in one commit; any regenerated results go in another. Push, open a draft PR (stacked if needed), make CI green, mark it ready, tell the user, and go on to the next phase.

Never commit `work/`. Commit `results/v2/evaluation/` only if the numbers changed, and explain why in the commit message.

## Phase 2: live features on real traffic

Three sub-PRs. Each starts from the latest `main`, or is stacked on the previous phase’s branch if that PR is not merged yet.

### 2a. Parity on the dataset’s own packets

**Branch:** `phase-2a/cic-pcap-parity`.

**Prerequisite (from the user):** one PCAP file of day 01-12 under `~/Desktop/CIC-DDoS2019/PCAP-01-12/`. If there is none, ask the user for it with these instructions, log BLOCKED and move on: open <http://cicresearch.ca//CICDataset/CICDDoS2019/>, fill in the form the site asks for, then go to Dataset, PCAPs, 01-12, download one file (a small one is enough), and save it in that folder.

1. Describe the file: its size, packet count, and first and last timestamps (read with `ddos_detection.flowmeter.iter_packets`). Never commit it.
2. Add a command, `ddos-detect parity PCAP --csv-dir data/01-12 --out results/v2/parity/<name>.json`, that:
   - extracts flows from the PCAP with `flowmeter`, streaming, printing progress, and with `--max-packets` for a first run;
   - reads only the CSV rows whose timestamps fall inside the capture’s time range, by streaming the 11 CSVs and comparing timestamp strings, never loading a whole file;
   - finds the clock offset between the CSV timestamps (local time) and the capture (UTC) by trying offsets from -12 h to +14 h in 15-minute steps and keeping the one that matches the most Flow IDs;
   - matches flows on Flow ID and start time (within 1 ms, after the offset) and compares every column;
   - writes the number of flows on each side, the share matched, and, for each column, the share of matched flows that agree (exactly, or within a relative difference of 1e-9).
3. Run it first with `--max-packets 1000000` to check the offset and the matching, then on the whole file in the background.
4. The four header-length columns are expected to differ, because they are corrupt in the CSVs for UDP. Targets: at least 95% of the CSV flows in the time range matched, and at least 99% agreement on each of the 59 behavioural features. If a target is missed, investigate with examples and explain the cause in the PR. Do not change the extractor’s feature rules on your own: put the evidence in the PR and ask the user (a hard stop for that decision only), and continue with other phases meanwhile.
5. Test the matching and offset logic on the existing fixtures: the fixture captures and their stored Java outputs, written in the CSV format.
6. Record the result in section 3 of `docs/feature_parity.md` and tick the roadmap item.

### 2b. False alarms on the user’s own traffic

**Branch:** `phase-2b/own-traffic`.

**Prerequisite (the user records it):** `~/Desktop/normal-traffic.pcap`, an hour or two of the user’s normal use. If it is missing, give the user this command to run in a separate Terminal window (it needs their password), log BLOCKED and move on:

```bash
sudo tcpdump -i en0 -w ~/Desktop/normal-traffic.pcap     # Ctrl+C to stop; en0 is usually Wi-Fi
```

The capture holds the user’s real traffic. It stays on the Mac and is never committed, and nothing from it but aggregate counts goes into the repository.

1. Replay it: `ddos-detect replay ~/Desktop/normal-traffic.pcap --model models/hgb_behavioural_01-12 --out work/own/events.jsonl`.
2. Add `scripts/own_traffic_report.py`. It writes `results/v2/own_traffic/summary.json` with aggregates only: capture length, packets, flows, flows flagged, flagged flows per hour, flagged flows by protocol (TCP, UDP, other) and by well-known destination port (53, 80, 443 and so on), and incidents opened. No IP addresses, hostnames or payloads.
3. Add a “Real traffic” section to `docs/evaluation.md`. If many flows are flagged, find which kinds and say so plainly. QUIC on UDP port 443 is the first suspect, because every packet carries payload, as in reflection traffic. Do not retrain on this capture in this PR.
4. In the PR, give the user the optional live-mode command to try themselves (it needs `sudo` and `pip install scapy`): `sudo .venv/bin/ddos-detect sniff en0 --model models/hgb_behavioural_01-12 --out work/live/events.jsonl`.

### 2c. Incident dashboard

**Branch:** `phase-2c/incident-dashboard`.

1. Add `src/ddos_detection/dashboard.py`: a Streamlit page over the incident events (JSON lines) written by `replay` and `sniff`. It shows open and closed incidents, flagged flows per destination over time, and counters. Keep the data functions (load, summarise) apart from the Streamlit code, and test them on events from replaying the fixture captures.
2. Add the optional dependency `dashboard = ["streamlit>=1.30"]` and a command, `ddos-detect dashboard --events FILE`.
3. Point the README at the new dashboard instead of v1’s. Check that the page starts (`streamlit run` in the background, then fetch `http://localhost:8501` with `curl`). In the PR, ask the user to take a screenshot for the README from a replay of a real capture (the PCAP from 2a, once it exists); add it in Phase 4.

## Phase 3: beyond per-flow detection

### 3a. Per-destination context features

**Branch:** `phase-3a/context-features`.

Why: 74.5% of SYN-flood flows have exactly the same 59 feature values as some benign flow, so no model that looks at one flow at a time can catch them. Real DDoS detectors look across flows: how many new flows a destination receives per second, and how many of them are half-open.

1. Define the features in one module, `src/ddos_detection/context.py`. Compute them from flow records only (start time, source, destination, source port, first-packet SYN), and only from flows that started earlier, never later ones:
   - flows to the same destination started in the last 1 s, and in the last 10 s;
   - distinct source ports and distinct source IPs among the last 10 s of those flows;
   - the share of those flows whose first packet is a SYN. In the CIC CSVs that flag is in the column named `ACK Flag Count`; see `CIC2019_FLAG_COLUMNS`.
2. Offline values need every flow, not just the sample. Stream the 11 CSVs once (in the background) and keep only the needed columns, in compact NumPy arrays under `work/context/` (about 1 GB for 50 million flows). Compute the windows per destination and join the results to the sample rows by Flow ID and timestamp. Write the augmented sample to `data/01-12-samples-context/`, which git ignores.
3. Live values: compute the same features in `live.py` from the stream of finished flows. On a replayed capture, measure and report how much the offline and live values differ. The expected source of difference is a flow that is still open when another one finishes.
4. Add the feature set `behavioural+context`, run the evaluation grid for `hgb` with it, and report results per attack type (especially SYN, UDP-lag and WebDDoS) together with benign false alarms.
5. Be honest about the lab: every attack hits one victim at very high rates, so rate features make lab detection easy. Next to the gains, report false alarms for the busiest benign destinations (the DNS resolvers) and, if 2b is done, on the user’s traffic.
6. Add tests on the fixtures. Update the data card, the evaluation, the roadmap, and the model card if the shipped model changes.

### 3b. Second capture day, 03-11

**Branch:** `phase-3b/day-03-11`.

**Prerequisite (from the user):** CSV-03-11 unzipped to `~/Desktop/CIC-DDoS2019/CSV-03-11/`. If it is missing, ask the user to download it from the same site (Dataset, CSVs, CSV-03-11), log BLOCKED and move on. When it is there, link it with `ln -sfn "$HOME/Desktop/CIC-DDoS2019/CSV-03-11" data/03-11`.

1. List the files and set `sampling.DAY_FILES["03-11"]` to the real file names. Add their sizes, SHA-256 hashes and flow counts to `src/ddos_detection/data/cic_ddos2019.json`.
2. Sample with the same settings (K = 20,000), run `ddos-detect profile`, and check whether the day-01-12 problems repeat: corrupt header columns, flag order, and labels that don’t match the published attack windows.
3. Extend `evaluate` so one config can load both days, then run `cross_day` (train on 01-12, test on 03-11). Report results per attack type, including Portmap, which appears only on 03-11.

### 3c. UDP-lag label check

**Branch:** `phase-3c/label-check`.

1. Add a config option that relabels UDP-lag flows with timestamps from 13:29:00 onwards as Syn. The evidence is finding 7 in `docs/data_card.md`.
2. Re-run “attack type unseen” and “later in the day” with and without the option, and report both side by side. Leave the default unchanged.

### 3d. Other datasets (optional)

**Branch:** `phase-3d/other-datasets`.

Skip this unless the user asks for it. CIC-IDS2017 (Friday, DDoS) and CSE-CIC-IDS2018 (the DDoS days) were made with other CICFlowMeter versions and use other column names. If asked: agree the scope with the user first (a hard stop, because the downloads are large), then add a column mapping, test the 01-12 model on their DDoS and benign flows, and report.

## Phase 4: presentation and release

**Branch:** `phase-4/presentation`.

1. Add a `Dockerfile` (python:3.12-slim, `pip install .`, entrypoint `ddos-detect`) and a CI job that builds it and replays one fixture capture inside it.
2. Write `docs/demo.md`: how to replay a CIC PCAP and watch incidents open and close on the dashboard. Ask the user to record a short screen recording or GIF of it and the dashboard screenshot from 2c, and add them when they arrive.
3. Update the README: the final results from phases 2 and 3, the architecture diagram, how to reproduce, the limitations, and links to every doc. Check every number against `results/` again.
4. Write `docs/writeup.md`, a two-page summary for recruiters: the problem, what v1 got wrong, what the data showed, and what v2 does.
5. Only when the user says so, after the PR is merged: tag and release with `gh release create v2.0.0` (an ask rule, so the user is asked to approve it), attaching the model folder and its checksums.

## Commits and pull requests

**Branches:** `phase-<n>/<topic>` (for example `phase-2a/cic-pcap-parity`), cut from the latest `main`. If the previous phase’s PR is not merged yet, cut the branch from that phase’s branch, open the PR against it, and make “Stacked on #\<number>” the first line of the description. When the user merges the lower PR, GitHub usually retargets the stacked one to `main` by itself; if it doesn’t, rebase onto `main` and say so in the PR.

**Commits**

- One logical change per commit. Code, regenerated results and docs go in separate commits.
- Subject: imperative, at most 72 characters, no full stop at the end (for example, “Add parity command for CIC-DDoS2019 PCAPs”).
- Body: why; what changed; which data (file names, plus SHA-256 hashes for new files); which numbers changed, old to new; how it was checked.
- Author: `GEETANSH-9 <geetanshpasrija@yahoo.com>`. A Claude co-author line on the commits you make is fine.
- Never commit `data/`, `work/`, PCAPs other than those in `tests/fixtures/pcap`, captures of the user’s traffic, `.env` files, tokens, or files over 5 MB. Check before every push with `git diff --stat main...HEAD`.

**Pull requests**

- Open as a draft (`gh pr create --draft`), make CI green, then run `gh pr ready` and tell the user. The user merges.
- Once review has started, add new commits instead of rewriting history. Rebase only when asked, or to retarget a stacked PR.
- If the user leaves review comments, answer each one with a commit or a reply on the PR.
- Write the body from `.github/pull_request_template.md`, which Phase 0 adds with this content:

```markdown
## What and why
<two or three sentences>

## Changes
- <one line per commit or group of commits>

## Data used
- <dataset, files, SHA-256 or registry entry; "none" if the change is code only>

## Results
<table of numbers that changed, old -> new, with the results/ file each comes from>

## How it was checked
- [ ] make lint test (paste the summary line)
- [ ] commands run, with run times: <...>
- [ ] CI green

## Not done / follow-ups
- <...>
```

## Definition of done (every phase)

A phase is done only when all of these hold:

- [ ] `make lint test` passes on the Mac and every CI job is green.
- [ ] New behaviour has tests on real data or real captures.
- [ ] Every new or changed number in README.md or `docs/` is in a file under `results/`, produced by a committed command that the PR names.
- [ ] README.md, the relevant docs, `docs/roadmap.md` and `docs/uplift-log.md` are updated, and any new data finding is in the data card.
- [ ] Every new dataset file has its size and SHA-256 hash in the registry.
- [ ] A retrained model has a regenerated model card, passes the load self-check and is under 5 MB.
- [ ] The diff contains no data, captures of the user’s traffic, secrets, or files over 5 MB.
- [ ] The PR follows the template, is marked ready, and the user has been told it is ready to review.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| You can’t read `~/Desktop/ImprovedDDOS copy` | Ask the user to quit and restart you with the last command in “For you”, which adds the folder with `--add-dir`. |
| `git fetch` from the bundle fails | The path contains a space: quote it. Check the file with `git bundle verify`. |
| `git push` fails with 403 or asks for a password | Run `gh auth status`. If logged out, ask the user to run `gh auth login`, then `gh auth setup-git`, in a separate Terminal window. |
| `pip install -e .` fails | Activate the venv first, run `pip install --upgrade pip setuptools wheel`, and use Python 3.12. |
| `load_detector` says the detector “scores its reference flows differently” | The installed scikit-learn differs from the version the model was saved with. Retrain with `make train`; never turn the check off. |
| A CI job fails only on Python 3.10 | A dependency has dropped Python 3.10. Add a version bound for 3.10 in `pyproject.toml`, or drop 3.10 from the CI matrix and say so in the PR. |
| ruff fails in CI but not on the Mac | CI installed a different ruff version. Pin `ruff==<the version on the Mac>` in the `dev` extra. |
| The Java reference build fails | It needs Java 21 (`brew install --cask temurin`) and network access to GitHub. CI runs the same check, so skipping it locally is fine. |
| Sampling is slow or runs out of memory | Use `--parallel 2`. The sampler resumes from finished segments, so re-run the same command. |
| A background job stopped when the session ended | Background tasks end when Claude Code exits. Re-run the job; the sampler resumes, the evaluation starts over. |
| The parity check matches almost no flows | The clock offset or the day is wrong. Print the capture’s first and last timestamps and the offset search table. |
| `tcpdump: en0: You don't have permission` (the user’s run) | It needs `sudo`. The Wi-Fi interface name is shown by `networksetup -listallhardwareports`. |
| The session drifts from the task | The user presses Esc and restates the phase and step; after two failed corrections, `/clear` and the resume prompt. |
| A long session gets slow | `/compact keep the current phase, branch and open steps`. |

## Prompts to paste into Claude Code

**To start everything**, after the commands in “For you”:

```text
Read docs/RUNBOOK.md and execute it end to end, starting with "Setup (Claude Code)". Follow "Instructions for Claude Code": keep going on your own, wait for me only at the hard stops, and keep docs/uplift-log.md up to date.
```

**To resume after a restart.** In the repository, `claude -c` continues the last conversation. In a new session, paste:

```text
Resume docs/RUNBOOK.md. Read CLAUDE.md, docs/RUNBOOK.md and docs/uplift-log.md, check git status and gh pr list --state all, tell me in three lines where things stand, then continue from the first step that isn't done.
```

**When you have provided something it was waiting for:**

```text
The <PCAP file / traffic capture / CSV-03-11 folder> is now at <path>. Pick up the phase that was blocked on it.
```

**Status check, any time:**

```text
Status check: which phase are we on, which branch, what is done and what is left, which PRs are open, and is CI green? Don't change anything.
```

**If CI fails and it hasn’t noticed:**

```text
CI failed on PR #<number>. Read the failing logs with gh, find the cause, fix it in a new commit and push. Don't skip or weaken any test.
```

**To run a single phase** (optional):

```text
Read CLAUDE.md and the "Phase <N>" section of docs/RUNBOOK.md, and do only that phase, on its own branch and PR.
```
