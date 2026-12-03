#!/usr/bin/env python3
"""Compare scalar and batch sends in the same authenticated Linux loopback workload."""
import argparse
import csv
import json
import resource
import subprocess
import sys
from pathlib import Path


def cpu_seconds():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path, help="new directory for profiles, reports and CSV")
    parser.add_argument("--pps", type=int, default=50_000)
    parser.add_argument("--duration", type=int, default=6)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    runner = Path(__file__).with_name("wan_bench.py")
    rows = []
    for trial, mode in enumerate(["scalar", "batch", "batch", "scalar", "scalar", "batch"], 1):
        workload = {
            "payload_bytes": 120, "target_pps": args.pps, "burst": 32,
            "deadline_ms": 150, "batch_send": mode == "batch",
        }
        profile = {
            "peers": 1, "flows_per_peer": 1, "duration_s": args.duration,
            "rounds": 1, "duplex": False, "flow_pps_ceiling": 5_000_000,
            "workloads": [workload],
        }
        config = output / f"{trial}-{mode}.json"
        config.write_text(json.dumps(profile, indent=2))
        logs = output / f"{trial}-{mode}"
        start = cpu_seconds()
        subprocess.run(
            [sys.executable, runner, "local", "direct", config, logs, "--binary", binary],
            check=True,
        )
        # Whole-process CPU includes both nodes, setup/teardown and the wrapper.
        cpu = cpu_seconds() - start
        tx, rx = [
            json.loads((logs / role / "run.json").read_text())["rounds"][0]["lanes"][0]
            for role in ["dial", "listen"]
        ]
        observed = rx["observation"]
        row = dict(trial=trial, mode=mode, offered_pps=tx["offered_pps"],
                   admitted_pps=tx["tx_admitted_pps"], delivered_pps=rx["rx_delivered_pps"],
                   missing=rx["rx_missing_after_admission"], cpu_s=round(cpu, 4),
                   udp_tx_pps=(tx["observation"]["udp_after"]["tx_datagrams"]
                               - tx["observation"]["udp_before"]["tx_datagrams"]) / args.duration,
                   control_rtt_p99_us=tx["observation"]["control_rtt_upper_us_p50_p95_p99_p999"][2],
                   invalid=observed["core_invalid"], replay=observed["core_replay"],
                   duplicates=observed["duplicates"], expired=observed["core_expired"])
        rows.append(row)
        print(json.dumps(row), flush=True)
    with (output / "comparison.csv").open("x", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    main()
