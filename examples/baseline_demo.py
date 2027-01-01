"""Generate two small captures with made-up addresses. No network access needed."""

from pathlib import Path

from scapy.all import Ether, IP, TCP, wrpcap


def attempt(destination, port):
    return Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="192.0.2.10", dst=destination) / TCP(dport=port, flags="S")


def main():
    usual = attempt("192.0.2.20", 443)
    changed = attempt("192.0.2.30", 8443)
    for name, packets in (("usual.pcap", [usual]), ("later.pcap", [usual, changed, changed])):
        with Path(name).open("xb") as output:
            wrpcap(output, packets)
        print(f"Created {name}")


if __name__ == "__main__":
    main()
