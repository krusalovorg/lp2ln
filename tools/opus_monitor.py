#!/usr/bin/env python3
"""Loopback-only viewer for live and completed lp2ln-rtc Opus JSONL journals."""
import argparse
from collections import deque
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import threading
import time


ASSETS = Path(__file__).with_name("opus_monitor_ui")
COUNTERS = (
    "tx_packets", "rx_packets", "tx_opus_bytes", "rx_opus_bytes", "decoded_frames",
    "plc_frames", "rx_sequence_gaps", "rx_duplicates", "rx_reordered", "rx_late",
)
MAX_LINE = 16 * 1024
MAX_READ = 1024 * 1024


def counter(value):
    return value if type(value) is int and 0 <= value <= 2**53 - 1 else None


def sample(record):
    if not isinstance(record, dict) or type(record.get("schema")) is not int or record["schema"] != 1:
        return None
    event, state = record.get("event"), record.get("status")
    key, side = record.get("run_id"), record.get("side")
    elapsed = counter(record.get("elapsed_ms"))
    if not isinstance(key, str) or not re.fullmatch(r"[a-f0-9]{32}", key):
        return None
    if side not in ("A", "B") or elapsed is None or event not in ("start", "sample", "final"):
        return None
    if state not in (("passed", "failed") if event == "final" else ("running",)):
        return None
    values = {name: counter(record.get(name)) for name in COUNTERS}
    for kind in ("local_source", "remote_source"):
        values[kind] = record.get(kind) if record.get(kind) in ("tone", "file") else None
    for key_name in ("remote_tone_frames", "active_decoded_samples"):
        values[key_name] = counter(record.get(key_name))
    for flag in ("local_signal_verified", "remote_signal_verified", "bidirectional_packet_receipts"):
        value = record.get(flag)
        values[flag] = value if event == "final" and type(value) is bool else None
    jitter = record.get("jitter_ms")
    has_interval = values["rx_packets"] is not None and values["rx_packets"] >= 2
    values["jitter_ms"] = jitter if has_interval and type(jitter) in (float, int) and 0 <= jitter <= 86400000 and math.isfinite(jitter) else None
    values["remote_tx_packets"] = counter(record.get("remote_tx_packets")) if event == "final" else None
    return dict(values, elapsed_ms=elapsed, event=event, status=state, side=side, run_id=key)


def rates(previous, current):
    result = {}
    for field, name, scale in (
        ("tx_packets", "tx_pps", 1000), ("rx_packets", "rx_pps", 1000),
        ("tx_opus_bytes", "tx_kbps", 8), ("rx_opus_bytes", "rx_kbps", 8),
    ):
        value = None
        if previous is not None:
            before, after = previous[field], current[field]
            dt = current["elapsed_ms"] - previous["elapsed_ms"]
            if dt > 0 and before is not None and after is not None and before <= after:
                value = round((after - before) * scale / dt, 3)
            elif dt == 0 and before == after:
                value = previous.get(name)
        result[name] = value
    return result


class Journal:
    def __init__(self, path):
        self.path = path
        self.file_id = None
        self.offset = 0
        self.tail = b""
        self.dropping_line = False
        self.reset_samples()

    def reset_samples(self):
        self.last = None
        self.history = deque(maxlen=120)
        self.last_write = 0
        self.invalid = 0

    def accept(self, line, modified):
        try:
            value = sample(json.loads(line))
        except (ValueError, UnicodeError, RecursionError):
            value = None
        if value is None:
            self.invalid += 1
            return
        if value["event"] == "start":
            self.reset_samples()
        if self.last and (any(value[k] != self.last[k] for k in ("side", "run_id"))
                          or value["elapsed_ms"] < self.last["elapsed_ms"] or self.last["event"] == "final"):
            self.invalid += 1
            return
        value.update(rates(self.last, value))
        point = {k: value[k] for k in ("elapsed_ms", "tx_pps", "rx_pps", "tx_kbps", "rx_kbps")}
        if self.last and self.last["elapsed_ms"] == value["elapsed_ms"]:
            self.history.pop()
        self.history.append(point)
        self.last, self.last_write = value, modified

    def poll(self):
        if self.path is None:
            return "unset"
        try:
            with self.path.open("rb") as stream:
                stat = os.fstat(stream.fileno())
                identity = (stat.st_dev, stat.st_ino)
                if self.file_id != identity or stat.st_size < self.offset:
                    self.reset_samples()
                    self.offset, self.tail, self.dropping_line = 0, b"", False
                    self.file_id = identity
                stream.seek(self.offset)
                data = self.tail + stream.read(MAX_READ)
                self.offset = stream.tell()
        except FileNotFoundError:
            return "waiting"
        except OSError:
            return "unreadable"
        lines = data.split(b"\n")
        self.tail = lines.pop()
        for line in lines:
            if self.dropping_line:
                self.dropping_line = False
            elif len(line) > MAX_LINE:
                self.invalid += 1
            elif line.strip():
                self.accept(line, stat.st_mtime)
        if self.dropping_line or len(self.tail) > MAX_LINE:
            if not self.dropping_line:
                self.invalid += 1
            self.tail = b""
            self.dropping_line = True
        if self.offset < stat.st_size:
            return "loading"
        if not self.last:
            return "invalid" if self.invalid else "waiting"
        if self.last["event"] == "final":
            return self.last["status"]
        return "stale" if time.time() - self.last_write > 5 else "live"

    def snapshot(self):
        state = self.poll()
        values = {k: v for k, v in (self.last or {}).items() if k not in ("run_id", "side")}
        return dict(state=state, sample=values, history=list(self.history), invalid_lines=self.invalid)


def final_loss(tx, rx):
    if not rx or rx["event"] != "final" or rx["rx_packets"] is None:
        return None
    sent = rx["remote_tx_packets"]
    if tx and tx["event"] == "final" and tx["tx_packets"] is not None:
        if sent is not None and sent != tx["tx_packets"]:
            return None
        if sent is not None or (tx["status"] == "passed" and rx["status"] == "passed"):
            sent = tx["tx_packets"]
    if sent is None or sent < rx["rx_packets"]:
        return None
    missing = sent - rx["rx_packets"]
    return {"missing": missing, "sent": sent, "percent": 100 * missing / sent if sent else None}


class Monitor:
    def __init__(self, pc, riga, topology="local"):
        self.sources = {"pc": Journal(pc), "riga": Journal(riga)}
        self.lock = threading.Lock()
        self.topology = topology

    def snapshot(self):
        with self.lock:
            sites = {k: source.snapshot() for k, source in self.sources.items()}
            pc, riga = [self.sources[k].last for k in ("pc", "riga")]
            mismatch = bool(pc and riga and (pc["run_id"] != riga["run_id"] or pc["side"] == riga["side"]))
            losses = {
                "pc": None if mismatch else final_loss(pc, riga),
                "riga": None if mismatch else final_loss(riga, pc),
            }
            return dict(sites=sites, topology=self.topology, mismatch=mismatch, losses=losses)


class Handler(BaseHTTPRequestHandler):
    def __init__(self, *args, monitor, **kwargs):
        self.monitor = monitor
        super().__init__(*args, **kwargs)

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        port = self.server.server_port
        if self.headers.get("Host", "").lower() not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            self.send_error(403)
            return
        if self.path == "/api/state":
            content = json.dumps(self.monitor.snapshot(), allow_nan=False).encode()
            mime = "application/json"
        else:
            static = {"/": ("index.html", "text/html"), "/monitor.css": ("monitor.css", "text/css"),
                      "/monitor.js": ("monitor.js", "text/javascript")}
            if self.path not in static:
                self.send_error(404)
                return
            name, mime = static[self.path]
            content = (ASSETS / name).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            self.wfile.write(content)
        except (BrokenPipeError, ConnectionResetError):
            pass


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--pc", type=Path, help="local PC telemetry JSONL")
    cli.add_argument("--riga", type=Path, help="local copy of Riga telemetry JSONL")
    cli.add_argument("--port", type=int, default=17883)
    cli.add_argument("--topology", choices=("local", "wan"), default="local",
                     help="local rehearsal or actual PC–Paris–Riga WAN (select explicitly)")
    args = cli.parse_args()
    if not 1 <= args.port <= 65535:
        cli.error("--port must be in 1..65535")
    if not args.pc and not args.riga:
        cli.error("provide at least one of --pc or --riga")
    handler = partial(Handler, monitor=Monitor(args.pc, args.riga, args.topology))
    with ThreadingHTTPServer(("127.0.0.1", args.port), handler) as server:
        print(f"LP2LN Opus monitor: http://127.0.0.1:{args.port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
