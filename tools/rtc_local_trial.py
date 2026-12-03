#!/usr/bin/env python3
"""Play a finite Opus source through three independent loopback processes."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time


def run(args):
    binary = args.binary.resolve(strict=True)
    if not 1 <= args.seconds <= 220:
        raise ValueError("duration must be 1..220 seconds")
    source = (args.audio or args.pcm).resolve(strict=True)
    out = args.output.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    env = os.environ.copy()
    for name in ("LP2LN_RTC_PCM", "LP2LN_RTC_TELEMETRY"):
        env.pop(name, None)

    with tempfile.TemporaryDirectory(prefix="rtc-", dir=out) as tmp, contextlib.ExitStack() as stack:
        private = Path(tmp)
        if args.audio:
            pcm = private / "source.pcm"
            subprocess.run(["ffmpeg", "-nostdin", "-v", "error", "-i", str(source),
                            "-map", "0:a:0", "-vn", "-ac", "1", "-ar", "48000",
                            "-t", str(args.seconds), "-f", "s16le", str(pcm)], check=True)
        else:
            pcm = source

        for role in ("relay", "a", "b"):
            subprocess.run([binary, "init", role, private / role], env=env, check=True)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            address = f"127.0.0.1:{sock.getsockname()[1]}"

        children = {}
        def start(role, pin1, pin2):
            logs = stack.enter_context((out / f"{role}.log").open("xb", buffering=0))
            role_env = env.copy()
            if role in ("a", "b"):
                role_env["LP2LN_RTC_TELEMETRY"] = str(out / f"{role}.jsonl")
            if role == "a":
                role_env["LP2LN_RTC_PCM"] = str(pcm)
            children[role] = subprocess.Popen(
                [binary, role, private / role, private / pin1, private / pin2,
                 address, str(args.seconds), out / f"{role}.json"],
                env=role_env, stdout=logs, stderr=subprocess.STDOUT)

        try:
            start("relay", "a/hop.pub", "b/hop.pub")
            until = time.monotonic() + 12
            while b"RTC_RELAY_READY" not in (out / "relay.log").read_bytes():
                if children["relay"].poll() is not None or time.monotonic() >= until:
                    raise RuntimeError(f"relay did not bind; see {out / 'relay.log'}")
                time.sleep(0.05)
            start("a", "relay/hop.pub", "b/endpoint.pub")
            start("b", "relay/hop.pub", "a/endpoint.pub")
            print(f"Loopback trial started. Telemetry: {out}", flush=True)
            until = time.monotonic() + args.seconds + 40
            while any(p.poll() is None for p in children.values()):
                for role, child in children.items():
                    if child.returncode not in (0, None):
                        raise RuntimeError(f"{role} exited with {child.returncode}; see {out / (role+'.log')}")
                if time.monotonic() >= until:
                    raise TimeoutError("local trial deadline")
                time.sleep(0.1)
            for role, child in children.items():
                report = json.loads((out / f"{role}.json").read_bytes())
                if child.returncode or report.get("passed") is not True:
                    raise RuntimeError(f"{role} failed; see {out / (role+'.json')}")
        finally:
            for child in children.values():
                if child.poll() is None:
                    child.kill()
            for child in children.values():
                child.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path, help="new report directory")
    parser.add_argument("--seconds", default=10, type=int)
    sources = parser.add_mutually_exclusive_group(required=True)
    sources.add_argument("--audio", type=Path, help="source to convert using local FFmpeg")
    sources.add_argument("--pcm", type=Path, help="existing 48 kHz mono S16LE input")
    run(parser.parse_args())
