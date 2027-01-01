"""Compare TCP connection attempts with a trusted capture."""

import json
from collections import OrderedDict, defaultdict
from ipaddress import IPv4Address
from pathlib import Path

from scapy.layers.inet import IP, TCP

from core.pcap_parser import PcapParser


MAX_ENDPOINTS = 100_000
MAX_BYTES = 8 * 1024 * 1024
MAX_RECENT = 4096


def connection(packet):
    if IP not in packet or TCP not in packet:
        return None
    # SYN starts a connection. Ignore replies, data and resets.
    tcp = packet[TCP]
    if int(tcp.flags) & 0x16 != 0x02:
        return None
    return packet[IP].src, packet[IP].dst, tcp.dport


class Baseline:
    def __init__(self):
        self.endpoints = set()
        self.destinations = defaultdict(set)
        self.ports = defaultdict(set)

    def handle_packet(self, packet):
        endpoint = connection(packet)
        if endpoint is not None:
            self.add(endpoint)

    def add(self, endpoint):
        if endpoint in self.endpoints:
            return
        if len(self.endpoints) >= MAX_ENDPOINTS:
            raise ValueError("Too many distinct connections for one baseline.")
        source, destination, port = endpoint
        self.endpoints.add(endpoint)
        self.destinations[source].add(destination)
        self.ports[source].add(port)

    def save(self, path):
        if not self.endpoints:
            raise ValueError("The capture contains no IPv4 TCP connection attempts.")
        data = {"version": 1, "endpoints": sorted(self.endpoints)}
        # Never replace an existing baseline or the input capture.
        with Path(path).open("x", encoding="utf-8") as output:
            json.dump(data, output, separators=(",", ":"))
            output.write("\n")

    @classmethod
    def load(cls, path):
        with Path(path).open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("Baseline exceeds 8 MiB.")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError("Unsupported baseline format.")
        rows = data.get("endpoints")
        if not isinstance(rows, list) or not rows or len(rows) > MAX_ENDPOINTS:
            raise ValueError("Invalid baseline endpoint list.")
        baseline = cls()
        for row in rows:
            if not isinstance(row, list) or len(row) != 3:
                raise ValueError("Invalid baseline endpoint.")
            source, destination, port = row
            if not isinstance(source, str) or not isinstance(destination, str):
                raise ValueError("Expected IPv4 addresses in the baseline.")
            if type(port) is not int or not 0 <= port <= 65535:
                raise ValueError("Invalid TCP port in the baseline.")
            baseline.add((str(IPv4Address(source)), str(IPv4Address(destination)), port))
        return baseline


def learn(capture, output):
    baseline = Baseline()
    PcapParser(capture, baseline).run()
    baseline.save(output)
    return len(baseline.endpoints)


class ConnectionMonitor:
    def __init__(self, baseline, logger):
        self.baseline = baseline
        self.logger = logger
        self.recent = OrderedDict()
        self.alert_count = 0

    def process_packet(self, packet):
        endpoint = connection(packet)
        if endpoint is None or endpoint in self.baseline.endpoints:
            return
        source, destination, port = endpoint
        if source not in self.baseline.destinations:
            return
        if endpoint in self.recent:
            self.recent.move_to_end(endpoint)
            return

        changes = []
        if destination not in self.baseline.destinations[source]:
            changes.append("new destination")
        if port not in self.baseline.ports[source]:
            changes.append("new port")
        reason = " and ".join(changes) or "new destination and port combination"
        info = f"{destination}:{port} | {reason} for {source}"
        self.logger("BASELINE_ALERT", source, destination, info, priority="REVIEW")
        self.alert_count += 1
        self.recent[endpoint] = None
        if len(self.recent) > MAX_RECENT:
            self.recent.popitem(last=False)
