#!/usr/bin/env python3
"""Run the Marten A/B/C ablation on the paper's 15 circuit instances."""
import argparse
import csv
import hashlib
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
from collections import defaultdict
from datetime import datetime
from decimal import Decimal, ROUND_HALF_UP

ROOT = Path(__file__).resolve().parents[2]
FILES = ("database", "circuit", "expected_output")
PARAMS = ("zd-zk-edb-rsa-public-v1.txt", "zd-zks-rsa-public-v1.txt")
CACHE = "hprime-cache-v2-shake256.tsv"
METRICS = ("commit_ms", "prove_ms", "verify_ms", "commitment_size_bytes", "proof_size_bytes")
BATCHES = ("prove_avx512_batches", "prove_scalar_batch_fallbacks")
GROUP = ("section", "d_bits", "ratio")


def positive(text):
    n = int(text)
    if n < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return n


def plan(quick, repetitions):
    # Match the original ordering. Rotate both across instances and across rounds.
    workloads = [(d, "") for d in range(3, 9)]
    workloads += [(d, r) for d in (5, 6, 7) for r in ("1:1", "1:2", "1:4")]
    if quick:
        workloads = [(3, ""), (5, "1:1")]
    for rep in range(repetitions):
        for i, (d, ratio) in enumerate(workloads):
            family = "g" if ratio else "m"
            folder = "generic" if ratio else "monotone/table"
            suffix = f"{d}-{ratio.replace(':', '_')}" if ratio else str(d)
            start = (i + rep) % 3
            for variant in "ABC"[start:] + "ABC"[:start]:
                is_a = variant == "A"
                yield dict(
                    suite="ablation", section="table4" if ratio else "table3",
                    d_bits=d, circuit_bits=d, ratio=ratio, variant=variant,
                    scheme="ZD" if is_a else "Marten-" + family.upper(),
                    binary="zd_main" if is_a else f"ablation_{variant.lower()}_{family}_main",
                    database=f"test-data/D/binary_data{d}.txt",
                    circuit=f"test-data/{folder}/circuits/circuit{suffix}.txt",
                    expected_output=f"test-data/{folder}/Df/Df{suffix}.txt",
                    repetition=rep + 1)


def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)


def fingerprint(state):
    return {name: hashlib.sha256((state / name).read_bytes()).hexdigest()
            for name in (*PARAMS, CACHE)}


def prepare(args, jobs, env):
    tool = str(args.build / "ablation_prewarm")
    databases = sorted({str(ROOT / job["database"]) for job in jobs})
    if not args.reuse_only:
        args.state.mkdir(parents=True, exist_ok=True)
        subprocess.run([tool, str(args.threads), *databases], env=env, check=True)
    # Ask the implementation for the exact key profiles without invoking Hprime.
    keys = subprocess.check_output([tool, "--keys", *databases], env=env, text=True)
    missing = set(keys.splitlines())
    required = len(missing)
    with (args.state / CACHE).open(encoding="ascii") as f:
        if f.readline().strip() != "ZKFEDB_HPRIME_CACHE_V1":
            raise ValueError("Unexpected Hprime cache format")
        for line in f:
            if not line.strip():
                continue
            domain, bits, encoded, prime = line.split()
            key = bytes.fromhex(encoded).decode("ascii")
            if int(prime, 16).bit_length() != int(bits):
                raise ValueError("Inconsistent Hprime entry width")
            missing.discard(f"{domain}\t{bits}\t{key}")
    if not required or missing:
        raise ValueError(f"Incomplete cache: {len(missing)} of {required} keys missing")
    print(f"Shared group: zd-zks. Hprime coverage: {required}/{required}.", flush=True)


def parse(text, require_avx512):
    values = {}
    for line in text.splitlines():
        name, _, value = line.partition("=")
        if name not in (*METRICS, *BATCHES, "accepted"):
            continue
        if name in values:
            raise ValueError(f"Duplicate metric: {name}")
        values[name] = value.strip()
    if values.get("accepted") != "true":
        raise ValueError("Proof verification did not succeed")
    for name in METRICS:
        value = float(values[name]) if name.endswith("_ms") else int(values[name])
        if not math.isfinite(value) or value <= 0:
            raise ValueError(f"Invalid metric: {name}")
        values[name] = value
    for name in BATCHES:
        values[name] = int(values[name])
        if values[name] < 0:
            raise ValueError(f"Invalid counter: {name}")
    if require_avx512 and not values["prove_avx512_batches"]:
        raise ValueError("No AVX-512 batch was executed during proving")
    return values


def internal_gates(circuit):
    # Each layer holds a count followed by (id, type, left, right) tuples.
    # The first layer contains inputs, which are excluded from Table 5.
    layers = (ROOT / circuit).read_text(encoding="ascii").splitlines()
    if len(layers) != int(layers[0]) + 1:
        raise ValueError(f"Unexpected layer count in {circuit}")
    return sum(int(line.split()[0]) for line in layers[2:])


def summarize(records, repetitions, output):
    groups = defaultdict(list)
    for row in records:
        key = tuple(row[k] for k in GROUP)
        groups[key, row["variant"]].append(row)
    stats = []
    by_case = defaultdict(dict)
    for (key, variant), runs in groups.items():
        if sorted(r["repetition"] for r in runs) != list(range(1, repetitions + 1)):
            raise ValueError(f"Missing or duplicate runs: {key} {variant}")
        item = dict(zip(GROUP, key), variant=variant, scheme=runs[0]["scheme"], n=len(runs))
        for metric in METRICS:
            samples = [row[metric] for row in runs]
            item[metric + "_mean"] = statistics.mean(samples)
            item[metric + "_sample_sd"] = statistics.stdev(samples) if len(samples) > 1 else ""
        stats.append(item)
        by_case[key][variant] = item
    ratios, table = [], []
    for key, variants in by_case.items():
        if set(variants) != set("ABC"):
            raise ValueError(f"Incomplete A/B/C comparison: {key}")
        for num, den in ("AB", "BC", "AC"):
            ratio = dict(zip(GROUP, key), numerator=num, denominator=den)
            for metric in METRICS:
                field = metric + "_mean"
                ratio[metric + "_ratio"] = variants[num][field] / variants[den][field]
            ratios.append(ratio)
        entry = dict(zip(GROUP, key), database_records=2 ** key[1] - 1)
        entry["internal_gates"] = internal_gates(groups[key, "A"][0]["circuit"])
        # Only round the presentation table, after computing all ratios.
        for phase, precision in (("prove", "0.01"), ("verify", "0.001")):
            for v in "ABC":
                seconds = Decimal(str(variants[v][phase + "_ms_mean"])) / 1000
                entry[f"{v}_{phase}_s"] = seconds.quantize(Decimal(precision), rounding=ROUND_HALF_UP)
        table.append(entry)
    write_csv(output / "ablation-stats.csv", stats)
    write_csv(output / "ablation-ratios.csv", ratios)
    write_csv(output / "table5.csv", table)


def run(args, jobs):
    path = args.output
    if not args.prepare_only and path.exists():
        raise ValueError(f"Choose a new output directory: {path}")
    env = dict(os.environ, ZKFEDB_STATE_DIR=str(args.state))
    for name in {"ablation_prewarm", "ablation_correctness", *(j["binary"] for j in jobs)}:
        if not os.access(args.build / name, os.X_OK):
            raise FileNotFoundError(f"Build the ablation binaries first. Missing: {args.build / name}")
    prepare(args, jobs, env)
    if args.prepare_only:
        return

    before = fingerprint(args.state)
    path.mkdir(parents=True)
    print(f"Results: {path}", flush=True)
    (path / "raw").mkdir()
    write_csv(path / "plan.csv", jobs)
    with (path / "state.sha256").open("w", encoding="utf-8") as f:
        for name, digest in before.items():
            print(f"{digest}  {name}", file=f)

    # Run the proof, tampering and edge-case checks outside the measurements.
    print("Checking correctness...", flush=True)
    with (path / "correctness.log").open("w", encoding="utf-8") as log:
        subprocess.run([args.build / "ablation_correctness", ROOT / "test-data"],
                       env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
    records = []
    for i, job in enumerate(jobs, start=1):
        label = f"{job['section']} {job['variant']} n={job['d_bits']} {job['ratio']}"
        print(f"[{i}/{len(jobs)}] {label} round={job['repetition']}", flush=True)
        log = path / "raw" / f"{i:03d}-{job['variant']}.log"
        bits = str(job["d_bits"])
        cmd = [args.build / job["binary"], bits, bits, *(ROOT / job[k] for k in FILES)]
        with log.open("x", encoding="utf-8") as f:
            result = subprocess.run(cmd, env=env, stdout=f, stderr=subprocess.STDOUT)
        if result.returncode:
            raise ValueError(f"Process exited with code {result.returncode}. See {log}")
        try:
            values = parse(log.read_text(encoding="utf-8"), args.require_avx512)
        except (KeyError, ValueError) as error:
            raise ValueError(f"{error}. See {log}") from error
        if fingerprint(args.state) != before:
            raise ValueError(f"Public parameters or Hprime cache changed. See {log}")
        records.append(dict(job, **values, exit_code=result.returncode,
                            raw_log=log.relative_to(path).as_posix()))
        write_csv(path / "all-runs.csv", records)
    summarize(records, args.repetitions, path)
    message = f"SUCCESS: {len(records)}/{len(jobs)} accepted. State unchanged."
    (path / "SUCCESS.txt").write_text(message + "\n", encoding="utf-8")
    print(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, default=ROOT / "build-ablation")
    parser.add_argument("--state", type=Path, default=Path(os.environ.get(
        "ZKFEDB_STATE_DIR") or ROOT / "runtime-state" / "ablation"))
    parser.add_argument("--output", type=Path, default=ROOT / "results" / "ablation" /
                        datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    parser.add_argument("--quick", action="store_true", help="One monotone and one general input")
    parser.add_argument("--repetitions", type=positive, help="Default: 3 (quick: 1)")
    parser.add_argument("--threads", type=positive, default=8, help="Precomputation workers only")
    parser.add_argument("--reuse-only", action="store_true",
                        help="Require existing parameters and complete Hprime coverage")
    parser.add_argument("--require-avx512", action="store_true",
                        help="Reject any measured run without AVX-512 batches")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--plan", action="store_true", help="Check inputs and print the schedule only")
    modes.add_argument("--prepare-only", action="store_true", help="Prepare or check state, then exit")
    args = parser.parse_args()
    args.build = args.build.resolve()
    args.state = args.state.resolve()
    args.output = args.output.resolve()
    args.repetitions = args.repetitions or (1 if args.quick else 3)
    jobs = list(plan(args.quick, args.repetitions))
    for file in {job[k] for job in jobs for k in FILES}:
        if not (ROOT / file).is_file():
            raise FileNotFoundError(ROOT / file)
    if args.plan:
        writer = csv.DictWriter(sys.stdout, fieldnames=jobs[0], lineterminator="\n")
        writer.writeheader()
        writer.writerows(jobs)
        return
    run(args, jobs)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"ERROR: {exc}")
