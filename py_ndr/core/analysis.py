import time
import json
import os
from collections import OrderedDict, deque
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.http import HTTPRequest
from scapy.layers.tls.all import TLS, TLSClientHello
from scapy.layers.tls.extensions import TLS_Ext_ServerName
from .ml_analyzer import MLAnomalyDetector

LOG_DIR = "logs"
LOG_FILE = os.path.join(LOG_DIR, "live_events.jsonl")


def log_event(event_type, src, dst, info, priority="INFO"):
    data = {"timestamp": time.time(), "type": event_type, "priority": priority,
            "src": src, "dst": dst, "info": info}
    os.makedirs(LOG_DIR, exist_ok=True)
    with open(LOG_FILE, "a", encoding="utf-8") as output:
        output.write(json.dumps(data) + "\n")


class L7Analyzer:
    def __init__(self, logger=None):
        self.log = logger or log_event
        self.seen_domains = set()

    def process_packet(self, pkt):
        if IP not in pkt:
            return
        src, dst = pkt[IP].src, pkt[IP].dst

        if DNS in pkt and DNSQR in pkt and pkt[DNS].qr == 0:
            name = pkt[DNSQR].qname
            if isinstance(name, bytes):
                query = name.decode(errors="replace").rstrip(".")
                if query and query not in self.seen_domains:
                    self.seen_domains.add(query)
                    self.log("DNS", src, dst, query)

        if HTTPRequest in pkt:
            request = pkt[HTTPRequest]
            if request.Host and request.Method:
                host = request.Host.decode(errors="replace")
                method = request.Method.decode(errors="replace")
                self.log("HTTP", src, dst, f"{method} {host}")

        if TCP in pkt and TLS in pkt and TLSClientHello in pkt and TLS_Ext_ServerName in pkt:
            for entry in pkt[TLS_Ext_ServerName].servernames:
                if entry.nametype == 0 and entry.servername:
                    name = entry.servername.decode(errors="replace")
                    self.log("HTTPS", src, dst, f"SNI: {name}")


class AnomalyAnalyzer:
    def __init__(self, window=10, port_threshold=15, logger=None):
        self.log = logger or log_event
        self.window = window
        self.port_threshold = port_threshold
        self.activity = OrderedDict()

    def process_packet(self, pkt):
        network = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if network is None or TCP not in network:
            return
        tcp = network[TCP]
        # Count the first SYN in a handshake. Skip replies, resets and data.
        if int(tcp.flags) & 0x17 != 0x02:
            return
        pair = (network.src, network.dst)
        now = float(pkt.time)
        if pair not in self.activity:
            if len(self.activity) >= 4096:
                self.activity.popitem(last=False)
            self.activity[pair] = (deque(), None)
        self.activity.move_to_end(pair)
        attempts, last_alert = self.activity[pair]
        if last_alert is not None and 0 <= now - last_alert <= self.window:
            return
        if attempts and now < attempts[-1][1]:
            attempts.clear()
        while attempts and now - attempts[0][1] > self.window:
            attempts.popleft()
        if any(port == tcp.dport for port, _ in attempts):
            return
        attempts.append((tcp.dport, now))
        if len(attempts) >= self.port_threshold:
            self.log("SCAN_ALERT", *pair, f"Connection attempts to {len(attempts)} distinct TCP ports",
                     priority="HIGH")
            attempts.clear()
            self.activity[pair] = (attempts, now)


class PacketEngine:
    def __init__(self, scan_threshold=15, window=10, ml_contamination=0.05, ml_batch=30, logger=None):
        logger = logger or log_event
        self.ml_detector = MLAnomalyDetector(
            contamination=ml_contamination, batch_time=ml_batch, logger_func=logger,
        )
        self.analyzers = [
            L7Analyzer(logger),
            AnomalyAnalyzer(port_threshold=scan_threshold, window=window, logger=logger),
            self.ml_detector,
        ]

    def handle_packet(self, pkt):
        for analyzer in self.analyzers:
            analyzer.process_packet(pkt)

    def finish(self):
        """Check the last batch of packets."""
        self.ml_detector.finish()
