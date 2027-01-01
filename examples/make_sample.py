"""Write a synthetic capture without accessing a network interface."""
from pathlib import Path

from scapy.all import DNS, DNSQR, IP, UDP, Ether, wrpcap


def main():
    target = Path("sample.pcap")
    packet = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="192.0.2.1", dst="192.0.2.53")
              / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname="example.org")))
    with target.open("xb") as output:
        wrpcap(output, [packet])
    print(f"Created {target.resolve()}")


if __name__ == "__main__":
    main()
