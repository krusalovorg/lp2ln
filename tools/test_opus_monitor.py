import http.client
import json
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
import unittest

from opus_monitor import Handler, Journal, MAX_LINE, Monitor


def event(side="A", event="sample", elapsed=1000, tx=50, rx=49, **extra):
    return {
        "schema": 1, "event": event, "status": "passed" if event == "final" else "running",
        "run_id": "a" * 32, "side": side, "elapsed_ms": elapsed,
        "tx_packets": tx, "rx_packets": rx, "tx_opus_bytes": 60 * tx, "rx_opus_bytes": 60 * rx,
        "rx_sequence_gaps": 1, "rx_reordered": 0, "rx_duplicates": 0, "jitter_ms": 1.25,
        **extra,
    }


def append(path, record):
    with path.open("ab") as stream:
        stream.write(json.dumps(record).encode() + b"\n")


class OpusMonitorTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.pc = Path(work.name, "private-file-name")
        self.riga = Path(work.name, "second-source")
        self.monitor = Monitor(self.pc, self.riga)

    def test_partial_line_and_actual_interval(self):
        append(self.pc, event(event="start", elapsed=0, tx=0, rx=0))
        wire = json.dumps(event(elapsed=1250)).encode()
        with self.pc.open("ab") as stream:
            stream.write(wire[:30])
        first = self.monitor.snapshot()["sites"]["pc"]
        self.assertIsNone(first["sample"]["tx_pps"])
        self.assertIsNone(first["sample"]["jitter_ms"])
        with self.pc.open("ab") as stream:
            stream.write(wire[30:] + b"\n")
        s = self.monitor.snapshot()["sites"]["pc"]
        self.assertEqual(len(s["history"]), 2)
        self.assertEqual(s["sample"]["tx_pps"], 40)
        self.assertEqual(s["sample"]["tx_kbps"], 19.2)
        self.assertEqual(s["sample"]["rx_pps"], 39.2)

    def test_final_receipt_or_pair_required(self):
        append(self.pc, event(event="final", rx=49, remote_tx_packets=50))
        snap = self.monitor.snapshot()
        self.assertEqual(snap["losses"]["riga"], {"missing": 1, "sent": 50, "percent": 2})
        self.assertIsNone(snap["losses"]["pc"])
        self.assertIsNone(snap["sites"]["pc"]["sample"]["rx_pps"])
        append(self.riga, event(side="B", event="final", tx=50, rx=50))
        self.assertEqual(self.monitor.snapshot()["losses"]["pc"]["missing"], 0)

    def test_reorder_gaps_never_become_live_loss(self):
        append(self.pc, event(rx_sequence_gaps=3))
        append(self.pc, event(elapsed=2000, rx=98, rx_sequence_gaps=0, rx_reordered=3))
        self.assertIsNone(self.monitor.snapshot()["losses"]["riga"])
        append(self.pc, event(event="final", elapsed=2500, status="failed", rx=98))
        append(self.riga, event(side="B", event="final", tx=100))
        self.assertIsNone(self.monitor.snapshot()["losses"]["riga"])

    def test_mismatch_and_conflicting_receipts(self):
        append(self.pc, event(event="final", tx=500))
        append(self.riga, event(side="B", event="final", remote_tx_packets=60))
        self.assertIsNone(self.monitor.snapshot()["losses"]["pc"])
        self.riga.unlink()
        append(self.riga, event(side="B", event="start", run_id="b" * 32, elapsed=0, rx=0, tx=0))
        snap = self.monitor.snapshot()
        self.assertTrue(snap["mismatch"])
        self.assertEqual(snap["losses"], {"pc": None, "riga": None})

    def test_malformed_long_line_and_private_fields(self):
        self.pc.write_bytes(b"x" * (MAX_LINE + 1))
        journal = self.monitor.sources["pc"]
        self.assertEqual(journal.poll(), "invalid")
        with self.pc.open("ab") as stream:
            stream.write(b"more\ninvalid\n")
        append(self.pc, event(local_source="unsafe-path", remote_debug="198.51.100.1"))
        raw = json.dumps(self.monitor.snapshot())
        self.assertNotIn("198.51", raw)
        self.assertNotIn("private-file-name", raw)
        self.assertNotIn("unsafe-path", raw)
        self.assertNotIn("a" * 32, raw)
        self.assertEqual(journal.invalid, 2)
        self.assertIsNone(journal.last["tx_pps"])

    def test_history_is_bounded_and_can_resume_after_replacement(self):
        source = Journal(self.pc)
        for i in range(150):
            append(self.pc, event(elapsed=i*1000, tx=i*50))
        source.poll()
        self.assertEqual(len(source.history), 120)
        self.pc.write_text("")
        source.poll()
        append(self.pc, event(event="start", elapsed=0, tx=0, rx=0))
        self.assertEqual(source.snapshot()["sample"]["tx_packets"], 0)
        self.assertEqual(len(source.history), 1)

    def test_http_routes_and_origin(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, monitor=self.monitor))
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            conn = http.client.HTTPConnection(*server.server_address, timeout=3)
            for path in ("/", "/monitor.css", "/monitor.js", "/api/state"):
                conn.request("GET", path)
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                self.assertTrue(response.read())
            conn.request("GET", "/api/state", headers={"Host": "public.example"})
            self.assertEqual(conn.getresponse().status, 403)
            conn.close()
            conn.request("GET", "/../opus_monitor.py")
            self.assertEqual(conn.getresponse().status, 404)
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
            worker.join()


if __name__ == "__main__":
    unittest.main()
