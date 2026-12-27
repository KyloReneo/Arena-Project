#!/usr/bin/env python3

import argparse
import csv
import json
import platform
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "tests" / "arena_loader"
RESULTS = ROOT  / "scripts" / "results"

def extract_int(pattern, text):
    match = re.search(pattern, text)
    return int(match.group(1)) if match else None

def run_once(index, timeout):
    start = time.perf_counter()

    try:
        result = subprocess.run(
            [str(BINARY)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False
        )

        output = result.stdout + result.stderr
        returncode = result.returncode
        timed_out = False

    except subprocess.TimeoutExpired as exc:
        output = str(exc)
        returncode = -1
        timed_out = True

    elapsed = (time.perf_counter() - start) * 1000

    allocation = extract_int(
        r"Allocation success:\s*(\d+)", output
    )

    free = extract_int(
        r"Free completed:\s*(\d+)", output
    )

    retval = extract_int(
        r"BPF return value:\s*(\d+)", output
    )

    passed = (
        not timed_out
        and returncode == 0
        and allocation == 1
        and free == 1
        and retval == 0
    )

    return {
        "run_id": index,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "kernel": platform.release(),
        "duration_ms": round(elapsed, 3),
        "exit_code": returncode,
        "bpf_retval": retval,
        "allocation_success": allocation,
        "free_completed": free,
        "timeout": timed_out,
        "status": "PASS" if passed else "FAIL",
        "output": output
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=100)
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args()

    if not 1 <= args.runs <= 10000:
        parser.error("--runs must be between 1 and 10000")

    if not 1 <= args.timeout <= 300:
        parser.error("--timeout must be between 1 and 300")

    if not BINARY.is_file():
        parser.error(f"Binary not found: {BINARY}")

    RESULTS.mkdir(parents=True, exist_ok=True)

    records = []
    failures = []

    for i in range(1, args.runs + 1):
        record = run_once(i, args.timeout)
        records.append(record)

        if record["status"] == "FAIL":
            failures.append(record)

        print(
            f"[{i}/{args.runs}] "
            f"{record['status']} "
            f"{record['duration_ms']:.2f} ms",
            flush=True
        )

    fields = [
        "run_id", "timestamp", "kernel",
        "duration_ms", "exit_code",
        "bpf_retval", "allocation_success",
        "free_completed", "timeout", "status"
    ]

    with (RESULTS / "baseline.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()

        for record in records:
            writer.writerow({
                key: record[key] for key in fields
            })

    with (RESULTS / "baseline_failures.json").open(
        "w", encoding="utf-8"
    ) as f:
        json.dump(failures, f, indent=2)

    passed = sum(
        r["status"] == "PASS" for r in records
    )

    durations = sorted(
        r["duration_ms"] for r in records
    )

    summary = {
        "kernel": platform.release(),
        "total_runs": len(records),
        "passed": passed,
        "failed": len(records) - passed,
        "success_rate": passed / len(records),
        "min_ms": durations[0],
        "max_ms": durations[-1],
        "median_ms": durations[len(durations) // 2],
        "measurement": "End-to-end process runtime"
    }

    with (RESULTS / "baseline_summary.json").open(
        "w", encoding="utf-8"
    ) as f:
        json.dump(summary, f, indent=2)

    print("\n========== SUMMARY ==========")
    print(json.dumps(summary, indent=2))
    print(f"\nResults: {RESULTS / 'baseline.csv'}")

    if failures:
        raise SystemExit(1)

if __name__ == "__main__":
    main()
