#!/usr/bin/env python3
"""Run finite authenticated LP2LN workloads and capture local host counters."""
import argparse
import csv
import hashlib
import json
import os
import platform
import random
import socket
import subprocess
import tempfile
import time
from pathlib import Path


def system_sample(pid, interface):
    sample = {"monotonic_s": time.monotonic()}
    if not Path("/proc/stat").exists():
        return sample
    with open("/proc/stat") as stream:
        sample["cpu_ticks"] = {
            line.split()[0]: list(map(int, line.split()[1:9]))
            for line in stream if line.startswith("cpu")
        }
    with open("/proc/net/snmp") as stream:
        udp = [line.split()[1:] for line in stream if line.startswith("Udp:")]
    if len(udp) == 2:
        sample["kernel_udp"] = dict(zip(udp[0], map(int, udp[1])))
    if interface:
        if "/" in interface or interface in (".", ".."):
            raise ValueError("invalid interface")
        stats = Path("/sys/class/net", interface, "statistics")
        sample["interface"] = {name: int((stats / name).read_text()) for name in (
            "rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_dropped", "tx_dropped",
            "rx_errors", "tx_errors")}
    try:
        # Skip pid and the entire parenthesized comm field.
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        sample["process_ticks"] = int(fields[11]) + int(fields[12])
        sample["rss_bytes"] = int(fields[21]) * os.sysconf("SC_PAGE_SIZE")
    except (FileNotFoundError, ProcessLookupError):
        pass
    return sample


def flat(data, prefix=""):
    result = {}
    for key, value in data.items():
        name = prefix + key
        if isinstance(value, dict):
            result.update(flat(value, name + "_"))
        else:
            result[name] = json.dumps(value) if isinstance(value, list) else value
    return result


def host_csv(out, metadata):
    with (out / "system.jsonl").open() as samples, (out / "system.csv").open("x", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["elapsed_s", "scope", "counter", "value", "unit"])
        first = previous = None
        for line in samples:
            now = json.loads(line)
            if first is None:
                first = now["monotonic_s"]
            at = round(now["monotonic_s"] - first, 3)
            if "rss_bytes" in now:
                writer.writerow([at, "process", "rss", now["rss_bytes"], "bytes"])
            if previous is not None:
                dt = now["monotonic_s"] - previous["monotonic_s"]
                if dt <= 0:
                    continue
                if "process_ticks" in now and "process_ticks" in previous:
                    cpu = (now["process_ticks"] - previous["process_ticks"]) / metadata["ticks_per_second"]
                    writer.writerow([at, "process", "cpu", round(100 * cpu / dt, 3), "percent_of_one_cpu"])
                for cpu, ticks in now.get("cpu_ticks", {}).items():
                    if cpu not in previous.get("cpu_ticks", {}):
                        continue
                    delta = [a-b for a, b in zip(ticks, previous["cpu_ticks"][cpu])]
                    total = sum(delta)
                    if total > 0 and min(delta) >= 0:
                        writer.writerow([at, cpu, "busy", round(100*(total-delta[3]-delta[4]-delta[7])/total,3), "percent"])
                        writer.writerow([at, cpu, "steal", round(100*delta[7]/total,3), "percent"])
                for scope in ("interface", "kernel_udp"):
                    for counter, value in now.get(scope, {}).items():
                        if counter in previous.get(scope, {}):
                            diff = value - previous[scope][counter]
                            if diff >= 0:
                                writer.writerow([at, scope, counter, round(diff/dt,3), "per_second"])
            previous = now


def summarize(out):
    data = json.loads((out / "run.json").read_text())
    if data["status"] != "complete":
        raise RuntimeError("benchmark failed; inspect local.log")
    rows = []
    summary = ["# LP2LN benchmark", "", f"Role **{data['role']}**. "
               f"Configured measurement window per round **{data['profile']['duration_s']} s**.", ""]
    for run in data["rounds"]:
        items = run.get("lanes", run.get("circuits", []))
        rows.extend({"round": run["round"], **flat(item)} for item in items)
        summary.extend([f"## Round {run['round']}", "",
                        f"Setup {run['setup_ms']} ms. Shutdown {run['cleanup_ms']} ms.", ""])
        if "lanes" in run:
            summary.extend(["| Peer / flow / sender side | Offered PPS | Admitted TX PPS | Delivered RX PPS | RX goodput bit/s | Missing after admission |",
                            "|---|---:|---:|---:|---:|---:|"])
            for r in sorted(items, key=lambda x:(x["peer"], x["flow"], x["initiator"])):
                summary.append(f"| {r['peer']} / {r['flow']} / "
                               f"{'initiator' if r['initiator'] else 'responder'} | "
                               f"{r['offered_pps']:.1f} | {r['tx_admitted_pps']:.1f} | "
                               f"{r['rx_delivered_pps']:.1f} | {r['rx_goodput_bps']:.0f} | "
                               f"{r['rx_missing_after_admission']} |")
        else:
            summary.extend(["| Peer / circuit | Hop RX records | Hop TX admissions | Dropped |",
                            "|---|---:|---:|---:|"])
            for r in items:
                summary.append(f"| {r['peer']} / {r['flow']} | {r['received']} | {r['forwarded']} | {r['dropped']} |")
        summary.append("")
    with (out / "flows.csv").open("x", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=sorted({key for row in rows for key in row}))
        writer.writeheader()
        writer.writerows(rows)
    with (out / "report.md").open("x") as stream:
        stream.write("\n".join(summary) + "\n")
    host_csv(out, json.loads((out / "environment.json").read_text()))


def record(binary, role, profile, keys, remote, address, out, interface=None):
    out.mkdir(mode=0o700)
    metadata = {"platform": platform.platform(), "architecture": platform.machine(),
                "logical_cpus": os.cpu_count(), "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                "profile_sha256": hashlib.sha256(profile.read_bytes()).hexdigest(),
                "ticks_per_second": os.sysconf("SC_CLK_TCK") if os.name == "posix" else None}
    (out / "environment.json").write_text(json.dumps(metadata, indent=2))
    with (out / "local.log").open("x") as logs, (out / "system.jsonl").open("x") as samples:
        proc = subprocess.Popen([binary, "run", role, profile, keys, remote, address, out / "run.json"],
                                stdout=logs, stderr=logs)
        try:
            while True:
                samples.write(json.dumps(system_sample(proc.pid, interface)) + "\n")
                samples.flush()
                try:
                    code = proc.wait(timeout=1)
                    break
                except subprocess.TimeoutExpired:
                    pass
            samples.write(json.dumps(system_sample(proc.pid, interface)) + "\n")
            if code:
                raise RuntimeError(f"{role} exited with status {code}. See {out / 'local.log'}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    summarize(out)


def loopback_address(ports, preferred):
    candidates = [preferred] if preferred is not None else random.sample(range(16000, 32768 - ports), 16)
    for base in candidates:
        if not 1024 <= base <= 65536 - ports:
            raise ValueError("requested local port range is invalid")
        try:
            for port in range(base, base + ports):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    probe.bind(("127.0.0.1", port))
        except OSError:
            continue
        return f"127.0.0.1:{base}"
    raise RuntimeError("no available consecutive loopback port range")


def local(args):
    # Loopback smoke uses two processes, distinct key stores and only a local
    # socket. WAN runs use the explicit, independently invoked run subcommand.
    args.output.mkdir(mode=0o700)
    config = json.loads(args.profile.read_text())
    peers = config["peers"]
    if not 1 <= peers <= 4096:
        raise ValueError("invalid number of peer pairs")
    with tempfile.TemporaryDirectory() as work:
        server, client = Path(work, "server"), Path(work, "client")
        circuit = args.mode == "relay"
        subprocess.run([args.binary, "init", server, str(1 if circuit else peers)], check=True)
        subprocess.run([args.binary, "init", client, str(2 * peers if circuit else peers)], check=True)
        addr = loopback_address(1 if circuit else peers, args.base_port)
        server_role, client_role = ("relay", "pair") if circuit else ("listen", "dial")
        import sys
        server_dir = args.output / server_role
        command = [sys.executable, __file__, "run", server_role, args.profile,
                   server, client / "public.json", addr, server_dir, "--binary", args.binary]
        # The wrapper supervises its child; wait for its bounded setup deadline
        # on client failure so neither process is left running.
        with subprocess.Popen(command) as listener:
            log = server_dir / "local.log"
            deadline = time.monotonic() + config.get("setup_timeout_s", 120)
            while not (log.exists() and "nodes ready" in log.read_text(errors="replace")):
                if listener.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"listener failed to start, see {log}")
                time.sleep(0.05)
            record(args.binary, client_role, args.profile, client, server / "public.json",
                   addr, args.output / client_role)
            if listener.wait() != 0:
                raise RuntimeError(f"listener failed, see {log}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    run = subs.add_parser("run")
    run.add_argument("role", choices=["listen", "dial", "relay", "pair"])
    run.add_argument("profile", type=Path)
    run.add_argument("keys", type=Path)
    run.add_argument("remote_ids", type=Path)
    run.add_argument("address")
    run.add_argument("output", type=Path)
    run.add_argument("--interface", help="Linux interface for host counters")
    smoke = subs.add_parser("local")
    smoke.add_argument("mode", choices=["direct", "relay"])
    smoke.add_argument("profile", type=Path)
    smoke.add_argument("output", type=Path)
    smoke.add_argument("--base-port", type=int, help="first consecutive loopback UDP port")
    for cmd in (run, smoke):
        cmd.add_argument("--binary", default=Path("target/release/lp2ln-bench"), type=Path)
    args = parser.parse_args()
    args.binary = args.binary.resolve(strict=True)
    if args.action == "local":
        local(args)
    else:
        record(args.binary, args.role, args.profile, args.keys, args.remote_ids, args.address,
               args.output, args.interface)


if __name__ == "__main__":
    main()
