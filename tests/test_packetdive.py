import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from scapy.all import IP, IPv6, TCP, Ether, wrpcap
from scapy.layers.tls.all import TLS, TLSClientHello
from scapy.layers.tls.extensions import ServerName, TLS_Ext_ServerName

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from py_ndr.core.analysis import AnomalyAnalyzer, L7Analyzer
from py_ndr.core.ml_analyzer import MLAnomalyDetector
from py_ndr.core.pcap_parser import PcapParser
from py_ndr.ui.dashboard import generate_traffic_table


class OfflineTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.work = Path(folder.name)

    def command(self, script, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / script), *args],
            cwd=self.work, capture_output=True, text=True, timeout=60,
        )

    def test_sample_through_cli(self):
        sample = self.command("examples/make_sample.py")
        self.assertEqual(sample.returncode, 0, sample.stderr)
        result = self.command("py_ndr/main.py", "--read", "sample.pcap")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Total packets: 1", result.stdout)
        events = (self.work / "logs/live_events.jsonl").read_text().splitlines()
        self.assertEqual(len(events), 1)
        event = json.loads(events[0])
        self.assertEqual((event["type"], event["info"]), ("DNS", "example.org"))

    def test_bad_inputs_fail(self):
        (self.work / "invalid.pcap").write_bytes(b"invalid")
        for name in ("missing.pcap", "invalid.pcap"):
            with self.subTest(name=name):
                result = self.command("py_ndr/main.py", "--read", name)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("PacketDive:", result.stderr)

    def test_parser_preserves_order(self):
        path = self.work / "input.pcap"
        wrpcap(str(path), [Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(dport=p) for p in (80, 443)])
        engine = Mock()
        self.assertEqual(PcapParser(str(path), engine).run(), 2)
        ports = [call.args[0][TCP].dport for call in engine.handle_packet.call_args_list]
        self.assertEqual(ports, [80, 443])


class AnalyzerTests(unittest.TestCase):
    @patch("py_ndr.core.analysis.log_event")
    def test_scan_uses_capture_time_and_distinct_ports(self, log):
        analyzer = AnomalyAnalyzer(window=10, port_threshold=2)
        for timestamp, port in [(1, 80), (2, 80), (20, 443)]:
            packet = IP() / TCP(dport=port)
            packet.time = timestamp
            analyzer.process_packet(packet)
        log.assert_not_called()
        packet = IP() / TCP(dport=22)
        packet.time = 21
        analyzer.process_packet(packet)
        self.assertEqual(log.call_args.args[0], "SCAN_ALERT")

    def test_replies_and_separate_destinations_do_not_count_as_scans(self):
        log = Mock()
        analyzer = AnomalyAnalyzer(port_threshold=2, logger=log)
        for port in (50000, 50001, 50002):
            analyzer.process_packet(IP() / TCP(sport=443, dport=port, flags="SA"))
            analyzer.process_packet(IP() / TCP(sport=443, dport=port, flags="PA"))
        for dst, port in [("192.0.2.1", 443), ("192.0.2.2", 80)]:
            analyzer.process_packet(IP(dst=dst) / TCP(dport=port, flags="S"))
        log.assert_not_called()

    def test_ipv6_scan_ignores_retries_and_has_a_cooldown(self):
        log = Mock()
        analyzer = AnomalyAnalyzer(port_threshold=2, logger=log)
        for port in (0, 0, 65535, 80, 443):
            pkt = IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(dport=port, flags="S")
            pkt.time = 10
            analyzer.process_packet(pkt)
        log.assert_called_once()
        self.assertEqual(log.call_args.args[1:3], ("2001:db8::1", "2001:db8::2"))

    @patch("py_ndr.core.analysis.log_event")
    def test_tls_server_name(self, log):
        extension = TLS_Ext_ServerName(servernames=[ServerName(servername=b"example.org")])
        packet = IP() / TCP() / TLS(msg=[TLSClientHello(ext=[extension])])
        L7Analyzer().process_packet(packet)
        self.assertEqual(log.call_args.args[-1], "SNI: example.org")

    def test_final_batch_is_processed(self):
        detector = MLAnomalyDetector()
        for index in range(5):
            packet = IP(src=f"192.0.2.{index + 1}")
            packet.time = index
            detector.process_packet(packet)
        detector.finish()
        self.assertFalse(detector.ip_stats)
        self.assertEqual(detector.model.n_features_in_, 2)

    def test_dashboard_treats_packet_metadata_as_text(self):
        table = generate_traffic_table([{"info": "[red]example.org[/red]"}]).renderable
        self.assertEqual(table.columns[-1]._cells[0].plain, "[red]example.org[/red]")
