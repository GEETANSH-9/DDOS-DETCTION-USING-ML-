"""Command-line entry point: ddos-detect <command> ...

    ddos-detect verify-data  DATA_DIR [--day 01-12]            sizes and SHA-256 against the registry
    ddos-detect sample       run|merge ...                      sample the full CSVs (see sampling.py)
    ddos-detect profile      DATA_DIR [--day 01-12] --out F     data-quality profile as JSON
    ddos-detect evaluate     --data DIR --config F --out DIR    run the evaluation grid
    ddos-detect report       --results DIR [--profile PATH]     tables and figures from evaluation results
    ddos-detect train        --data DIR --out DIR               train and save the detector
    ddos-detect score        --model DIR FLOWS.csv --out F      score flows from a CICFlowMeter-format CSV
    ddos-detect extract      PCAP --out FLOWS.csv               CICFlowMeter-compatible flows from a pcap
    ddos-detect replay       PCAP --model DIR --out EVENTS.jsonl run a capture through the live pipeline
    ddos-detect sniff        IFACE --model DIR                  live capture (needs scapy and root)
    ddos-detect dashboard    --events EVENTS.jsonl              incident dashboard (needs streamlit)
    ddos-detect context      build|augment|compare ...          per-destination context features
    ddos-detect parity       PCAP --csv-dir DIR --out F.json    extractor vs CSV rows on a CIC-DDoS2019 PCAP
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DEFAULT_PROFILE = Path("results/v2/data_profile_01-12.json")


def _cmd_evaluate(args) -> int:
    import pandas as pd

    from .config import load_config
    from .evaluate import data_summary, evaluate, save_results
    from .io import read_day
    from .labels import apply_label_options

    cfg = load_config(args.config)
    ev = cfg["evaluation"]
    days = list(ev.get("days", [ev.get("day", "01-12")]))
    if len(args.data) != len(days):
        raise SystemExit(f"--data needs one folder per day in the config ({', '.join(days)}); got {len(args.data)}")
    df = pd.concat([read_day(d, day) for d, day in zip(args.data, days, strict=True)], ignore_index=True)
    df = apply_label_options(df, ev)
    runs = cfg["runs"]
    if args.only:
        runs = [r for r in runs if r.label in args.only]
    results = evaluate(df, runs, target_fpr=float(ev.get("target_fpr", 0.001)), seed=int(ev.get("seed", 42)))
    cfg_out = {"config_file": str(args.config), "evaluation": ev, "runs": runs}
    save_results(results, args.out, cfg_out, data_summary(df))
    print(f"wrote {args.out}")
    return 0


def _cmd_report(args) -> int:
    from .report import write_report

    profile = args.profile
    if profile is None and DEFAULT_PROFILE.exists():
        profile = DEFAULT_PROFILE
    write_report(args.results, args.out or args.results, profile)
    return 0


def _cmd_train(args) -> int:
    from .train import train_detector

    info = train_detector(args.data, args.out, day=args.day, model=args.model, feature_set=args.features,
                          target_fpr=args.target_fpr, seed=args.seed)
    print(json.dumps(info, indent=2, default=str))
    return 0


def _cmd_score(args) -> int:
    import pandas as pd

    from .io import read_flows
    from .model_io import load_detector

    det = load_detector(args.model)
    df = read_flows(args.flows) if "Label" in pd.read_csv(args.flows, nrows=0).columns.str.strip() \
        else pd.read_csv(args.flows)
    scored = det.score_frame(df)
    scored.to_csv(args.out, index=False)
    print(f"{int(scored['alert'].sum())} of {len(scored)} flows above the threshold; wrote {args.out}")
    return 0


def _cmd_verify(args) -> int:
    from .registry import verify_files

    report = verify_files(args.data_dir, args.day, check_hash=not args.size_only)
    print(json.dumps(report, indent=2))
    return 0 if all(r["ok"] for r in report["files"]) else 1


def _cmd_profile(args) -> int:
    from .io import read_day
    from .profile import profile

    out = profile(read_day(args.data_dir, args.day))
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, indent=2, default=str))
    print(f"wrote {args.out}")
    return 0


def _cmd_extract(args) -> int:
    from .flowmeter import extract_to_csv

    n = extract_to_csv(args.pcap, args.out, flow_timeout_s=args.flow_timeout, activity_timeout_s=args.idle_timeout)
    print(f"{n} flows written to {args.out}")
    return 0


def _live_kwargs(args) -> dict:
    from .live import IncidentTracker

    return {"tracker": IncidentTracker(args.min_flows, args.window, args.quiet), "idle_emit_s": args.idle_emit}


def _cmd_replay(args) -> int:
    from .live import replay
    from .model_io import load_detector

    res = replay(args.pcap, load_detector(args.model), out_jsonl=args.out, **_live_kwargs(args))
    opened = [e for e in res.pop("events") if e["event"] == "opened"]
    print(json.dumps({**res, "incidents_opened": len(opened)}, indent=2))
    return 0


def _cmd_sniff(args) -> int:  # pragma: no cover
    from .live import sniff
    from .model_io import load_detector

    sniff(args.interface, load_detector(args.model), out_jsonl=args.out, **_live_kwargs(args))
    return 0


def _cmd_context(args) -> int:
    from . import context

    if args.action == "build":
        from .io import find_day_files

        info = context.build_index(find_day_files(args.data_dir, args.day), args.work, parallel=args.parallel)
        print(json.dumps({k: v for k, v in info.items() if k != "segments"}, indent=2))
    elif args.action == "augment":
        context.augment_samples(context.ContextIndex.load(args.work), args.samples, args.out, day=args.day)
    else:
        from .model_io import load_detector

        det = load_detector(args.model)
        res = [context.compare_live_offline(p, det, **_live_kwargs(args)) for p in args.pcaps]
        text = json.dumps(res, indent=2)
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(text + "\n")
        print(text)
    return 0


def _cmd_parity(args) -> int:
    from .io import find_day_files
    from .parity import run, write

    res = run(args.pcap, find_day_files(args.csv_dir, args.day), max_packets=args.max_packets,
              parallel=args.parallel)
    print(f"wrote {write(res, args.out)}")
    summary = {k: res[k] for k in ("csv_rows_in_range", "our_flows", "matched", "matched_share_of_csv",
                                   "behavioural_min_agreement", "behavioural_columns_below_99pct")}
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_dashboard(args) -> int:  # pragma: no cover - starts a server
    from .dashboard import launch

    return launch(args.events, port=args.port, headless=args.headless)


def _add_live_options(p) -> None:
    p.add_argument("--model", required=True, type=Path)
    p.add_argument("--min-flows", type=int, default=20, help="flagged flows to one destination that open an incident")
    p.add_argument("--window", type=float, default=10.0, help="seconds within which those flows must arrive")
    p.add_argument("--quiet", type=float, default=30.0, help="seconds without flagged flows that close an incident")
    p.add_argument("--idle-emit", type=float, default=5.0, help="score a flow after this many idle seconds")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "sample":
        from .sampling import main as sampling_main

        return sampling_main(argv[1:])
    ap = argparse.ArgumentParser(prog="ddos-detect", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("evaluate", help="run the evaluation grid")
    p.add_argument("--data", required=True, type=Path, nargs="+",
                   help="sample folder; one per day, in the order of the config's [evaluation] days")
    p.add_argument("--config", default=Path("configs/evaluation.toml"), type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--only", nargs="*", help="run only these run labels")
    p.set_defaults(fn=_cmd_evaluate)

    p = sub.add_parser("report", help="tables and figures from evaluation results")
    p.add_argument("--results", required=True, type=Path)
    p.add_argument("--out", type=Path)
    p.add_argument("--profile", type=Path, default=None,
                   help=f"data profile JSON for the second figure (default: {DEFAULT_PROFILE} if it exists)")
    p.set_defaults(fn=_cmd_report)

    p = sub.add_parser("train", help="train and save the detector")
    p.add_argument("--data", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--day", default="01-12")
    p.add_argument("--model", default="hgb")
    p.add_argument("--features", default="behavioural")
    p.add_argument("--target-fpr", type=float, default=0.001)
    p.add_argument("--seed", type=int, default=42)
    p.set_defaults(fn=_cmd_train)

    p = sub.add_parser("score", help="score a CICFlowMeter-format CSV with a saved detector")
    p.add_argument("--model", required=True, type=Path)
    p.add_argument("flows", type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.set_defaults(fn=_cmd_score)

    p = sub.add_parser("verify-data", help="check file sizes and SHA-256 against the registry")
    p.add_argument("data_dir", type=Path)
    p.add_argument("--day", default="01-12")
    p.add_argument("--size-only", action="store_true")
    p.set_defaults(fn=_cmd_verify)

    p = sub.add_parser("profile", help="data-quality profile of one day's files")
    p.add_argument("data_dir", type=Path)
    p.add_argument("--day", default="01-12")
    p.add_argument("--out", required=True, type=Path)
    p.set_defaults(fn=_cmd_profile)

    p = sub.add_parser("extract", help="CICFlowMeter-compatible flow features from a pcap file")
    p.add_argument("pcap", type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--flow-timeout", type=float, default=120.0)
    p.add_argument("--idle-timeout", type=float, default=5.0)
    p.set_defaults(fn=_cmd_extract)

    p = sub.add_parser("replay", help="run a capture file through the live pipeline")
    p.add_argument("pcap", type=Path)
    p.add_argument("--out", type=Path, help="write incident events here (JSON lines)")
    _add_live_options(p)
    p.set_defaults(fn=_cmd_replay)

    p = sub.add_parser("sniff", help="detect on a live interface (pip install scapy; run as root)")
    p.add_argument("interface")
    p.add_argument("--out", type=Path)
    _add_live_options(p)
    p.set_defaults(fn=_cmd_sniff)

    p = sub.add_parser("parity", help="our extractor on a CIC-DDoS2019 PCAP against the published CSV rows")
    p.add_argument("pcap", type=Path)
    p.add_argument("--csv-dir", required=True, type=Path)
    p.add_argument("--day", default="01-12")
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--max-packets", type=int)
    p.add_argument("--parallel", type=int, default=4)
    p.set_defaults(fn=_cmd_parity)

    p = sub.add_parser("context", help="per-destination context features: build | augment | compare")
    csub = p.add_subparsers(dest="action", required=True)
    c = csub.add_parser("build", help="stream the full CSVs once into work/context/index.npz")
    c.add_argument("data_dir", type=Path)
    c.add_argument("--day", default="01-12")
    c.add_argument("--work", default=Path("work/context"), type=Path)
    c.add_argument("--parallel", type=int, default=4)
    c = csub.add_parser("augment", help="add the context columns to a sample folder")
    c.add_argument("--work", default=Path("work/context"), type=Path)
    c.add_argument("--samples", required=True, type=Path)
    c.add_argument("--out", required=True, type=Path)
    c.add_argument("--day", default="01-12")
    c = csub.add_parser("compare", help="live against offline context values on replayed captures")
    c.add_argument("pcaps", nargs="+", type=Path)
    c.add_argument("--out", type=Path)
    _add_live_options(c)
    p.set_defaults(fn=_cmd_context)

    p = sub.add_parser("dashboard", help="incident dashboard over replay/sniff events (pip install -e .[dashboard])")
    p.add_argument("--events", required=True, type=Path)
    p.add_argument("--port", type=int, default=8501)
    p.add_argument("--headless", action="store_true", help="don't open a browser")
    p.set_defaults(fn=_cmd_dashboard)

    sub.add_parser("sample", help="sample full CIC-DDoS2019 CSVs (run|merge; see --help of each)")
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
