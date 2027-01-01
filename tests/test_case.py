import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scapy.all import DNS, DNSQR, Ether, IP, UDP, wrpcap

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from py_ndr import cli as main
from py_ndr.ui.dashboard import tail_file


class CaseTests(unittest.TestCase):
    def cli(self, folder, *args):
        return subprocess.run([sys.executable, str(ROOT / "py_ndr/main.py"), *args],
                              cwd=folder, capture_output=True, text=True, timeout=60)

    def test_isolated_timeline_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            packets = []
            for timestamp, name in [(102, "one.example"), (100, "two.example")]:
                pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="192.0.2.1", dst="192.0.2.2") / UDP(dport=53) / DNS(qd=DNSQR(qname=name))
                pkt.time = timestamp
                packets.append(pkt)
            wrpcap(str(folder / "sample.pcap"), packets)
            args = ("--read", "sample.pcap", "--case-dir", "review")
            result = self.cli(tmp, *args)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads((folder / "review/summary.json").read_text())
            self.assertEqual(report["packets"], 2)
            self.assertEqual(report["events_by_type"], {"DNS": 2})
            self.assertEqual(report["events_by_priority"], {"INFO": 2})
            self.assertEqual((report["first_packet_unix"], report["last_packet_unix"]), (100, 102))
            events = (folder / "review/events.jsonl").read_text()
            self.assertEqual([json.loads(row)["timestamp"] for row in events.splitlines()], [102, 100])
            self.assertFalse((folder / "logs").exists())
            self.assertNotEqual(self.cli(tmp, *args).returncode, 0)
            self.assertEqual(events, (folder / "review/events.jsonl").read_text())

    def test_dashboard_reads_first_event_in_new_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "live.jsonl"
            with patch("py_ndr.ui.dashboard.time.sleep"):
                feed = tail_file(path)
                try:
                    self.assertEqual(next(feed), ([], []))
                    path.write_text('[]\n{"type":"DNS","priority":"INFO"}\n')
                    events, _ = next(feed)
                    self.assertEqual(events[0]["type"], "DNS")
                finally:
                    feed.close()

    def test_incomplete_case_has_no_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.cli(tmp, "--read", "missing.pcap", "--case-dir", "review")
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((Path(tmp) / "review/summary.json").exists())

    def test_capture_error_reaches_caller_and_closes_writer(self):
        with patch("py_ndr.core.capture.sniff", side_effect=OSError("interface unavailable")), \
             patch.object(main, "PacketWriter") as writer:
            with self.assertRaisesRegex(OSError, "interface unavailable"):
                main.run_live()
            writer.return_value.close.assert_called_once()
