import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from scapy.all import IP, TCP, UDP

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from py_ndr.core.baseline import Baseline, ConnectionMonitor
from py_ndr.cli import make_engine


def packet(destination="192.0.2.20", port=443, source="192.0.2.10", flags="S"):
    return IP(src=source, dst=destination) / TCP(flags=flags, dport=port)


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.baseline = Baseline()
        self.baseline.handle_packet(packet())
        self.baseline.handle_packet(packet("192.0.2.30", 80))
        self.logger = Mock()
        self.monitor = ConnectionMonitor(self.baseline, self.logger)

    def test_only_new_outbound_attempts_from_known_sources(self):
        for item in (packet(), packet(port=22, flags="SA"), packet(port=22, flags="A"),
                     packet(port=22, flags="SR"), packet(port=22, source="192.0.2.11"),
                     IP() / UDP()):
            self.monitor.process_packet(item)
        self.logger.assert_not_called()

    def test_explains_what_changed(self):
        for item, reason in (
            (packet(port=22), "new port"),
            (packet("192.0.2.40"), "new destination"),
            (packet("192.0.2.30"), "new destination and port combination"),
            (packet("192.0.2.40", 22), "new destination and new port"),
        ):
            self.monitor.process_packet(item)
            self.monitor.process_packet(item)
            self.assertIn(reason, self.logger.call_args.args[3])
        self.assertEqual(self.logger.call_count, 4)
        self.assertEqual(len(self.baseline.endpoints), 2)

    def test_recent_cache_is_bounded(self):
        with patch("py_ndr.core.baseline.MAX_RECENT", 1):
            self.monitor.process_packet(packet(port=22))
            self.monitor.process_packet(packet(port=23))
            self.assertEqual(len(self.monitor.recent), 1)
            self.monitor.process_packet(packet(port=22))
        self.assertEqual(self.monitor.alert_count, 3)

    def test_engine_still_finishes_ml_batch(self):
        engine = make_engine(self.monitor)
        with patch.object(engine.ml_detector, "finish") as finish:
            engine.finish()
            finish.assert_called_once()

    def test_rejects_invalid_files_and_empty_training(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.json"
            with self.assertRaises(ValueError):
                Baseline().save(path)
            self.assertFalse(path.exists())
            for rows in ([], [["invalid", "192.0.2.10", 80]], [["192.0.2.10", "192.0.2.20", True]]):
                path.write_text(json.dumps({"version": 1, "endpoints": rows}))
                with self.assertRaises(ValueError):
                    Baseline.load(path)

    def test_demo_from_command_line(self):
        with tempfile.TemporaryDirectory() as folder:
            def run(script, *args):
                return subprocess.run(
                    [sys.executable, str(ROOT / script), *args],
                    cwd=folder, capture_output=True, text=True, timeout=60,
                )

            demo = run("examples/baseline_demo.py")
            self.assertEqual(demo.returncode, 0, demo.stderr)
            args = ("py_ndr/main.py", "--read", "usual.pcap", "--learn-baseline", "usual.baseline.json")
            learned = run(*args)
            self.assertEqual(learned.returncode, 0, learned.stderr)
            path = Path(folder) / "usual.baseline.json"
            original = path.read_bytes()
            self.assertFalse((Path(folder) / "logs").exists())
            result = run("py_ndr/main.py", "--read", "later.pcap", "--baseline", path)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Connection changes: 1", result.stdout)
            events = (Path(folder) / "logs/live_events.jsonl").read_text().splitlines()
            self.assertEqual(len(events), 1)
            event = json.loads(events[0])
            self.assertEqual(event["type"], "BASELINE_ALERT")
            self.assertIn("192.0.2.30:8443", event["info"])
            self.assertEqual(run(*args).returncode, 1)
            self.assertEqual(path.read_bytes(), original)
