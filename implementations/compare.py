#!/usr/bin/env python3
"""Turn the output of compare.c and pairs.c into results/implementations.json.

    compare.py compare.json --pairs pairs.json --commit SHA --out run.json
                                                            one machine: add the Python timings and the environment
    compare.py --merge run1.json run2.json ... --out FILE   several machines in one file, as the page reads it

The main benchmark calls liboqs from Python. Timing the same operations both ways on one machine shows how much of its
numbers is the algorithm, and how much is Python, the wrapper and the system's random generator.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

KEEP = ("median_us", "p25_us", "p75_us")


def one_machine(measured: Path, pairs: Path, commit: str) -> dict:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "benchmark"))
    import bench

    data = json.loads(measured.read_text(encoding="utf-8"))
    rows = data.pop("rows")
    env = bench.environment()
    if data["liboqs"] != env["liboqs"]:
        sys.exit(f"compare.c used liboqs {data['liboqs']}, Python uses {env['liboqs']}")
    timings: dict[str, dict] = {}
    for row in rows:
        name = row["algorithm"]
        if name not in timings:
            print(f"{name} from Python ...", file=sys.stderr, flush=True)
            measure = bench.kem_oqs if name.startswith("ML-KEM") else bench.sig_oqs
            timings[name] = measure(name, name)["timings"]
        row["python"] = {k: timings[name][row["operation"]][k] for k in KEEP}
    gcc = subprocess.run(["gcc", "--version"], capture_output=True, text=True, check=True).stdout.splitlines()[0]
    return {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "settings": {k: data[k] for k in ("checks", "calls", "message_bytes")},
        "environment": {**env, "compiler": gcc, "fastpq_commit": commit, "fastpq_target": data["fastpq_target"]},
        "rows": rows,
        "pairs": json.loads(pairs.read_text(encoding="utf-8")),
    }


def show(run: dict) -> None:
    env = run["environment"]
    print(f"\n{env['cpu']}: liboqs {env['liboqs']}, fastpq ({env['fastpq_target']}), median microseconds")
    print(f"{'':20}{'liboqs':>10}{'fastpq':>10}{'ratio':>8}{'liboqs from Python':>21}")
    for r in run["rows"]:
        a, b, c = (r[k]["median_us"] for k in ("liboqs", "fastpq", "python"))
        print(f"{r['algorithm'] + ' ' + r['operation']:20}{a:10.2f}{b:10.2f}{a / b:7.2f}x{c:12.2f} ({c - a:+.2f})")
    if "pairs" not in run:  # runs from before pairs.c
        return
    libraries = run["pairs"]["versions"]
    print("\n" + ", ".join(f"{name}: {version}" for name, version in libraries.items()))
    print(f"{'':20}" + "".join(f"{name:>10}" for name in libraries))
    for r in run["pairs"]["rows"]:
        cells = (f"{r[name]['median_us']:10.2f}" if name in r else f"{'':10}" for name in libraries)
        print(f"{r['algorithm'] + ' ' + r['operation']:20}" + "".join(cells))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("inputs", nargs="+", type=Path)
    parser.add_argument("--merge", action="store_true", help="the inputs are finished runs from several machines")
    parser.add_argument("--pairs", type=Path, help="the output of pairs.c on the same machine")
    parser.add_argument("--commit", help="the crypto-notes commit that was built")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    if args.merge:
        runs = sorted((json.loads(p.read_text(encoding="utf-8")) for p in args.inputs), key=lambda r: (r["environment"]["cpu"], r["generated_at"]))
        out: dict = {"runs": runs}
    else:
        if len(args.inputs) != 1 or not args.pairs or not args.commit:
            parser.error("without --merge, give one input, --pairs and --commit")
        runs = [one_machine(args.inputs[0], args.pairs, args.commit)]
        out = runs[0]
    for run in runs:
        show(run)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"\nwrote {args.out}")


if __name__ == "__main__":
    main()
