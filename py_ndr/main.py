import time
import threading
import queue
import os
import argparse
from scapy.error import Scapy_Exception

import config
from core.capture import PacketCapture
from core.analysis import PacketEngine, log_event
from core.baseline import Baseline, ConnectionMonitor, learn
from core.storage import PacketWriter
from core.pcap_parser import PcapParser


def make_engine(monitor):
    engine = PacketEngine(
        config.PORT_SCAN_THRESHOLD, config.SCAN_WINDOW,
        config.ML_CONTAMINATION, config.ML_BATCH_TIME,
    )
    if monitor is not None:
        engine.analyzers.append(monitor)
    return engine


def run_live(monitor=None):
    packet_queue = queue.Queue(maxsize=5000)
    stop_event = threading.Event()

    print(f"[*] Starting capture on {config.INTERFACE or 'default interface'}...")
    sniffer_thread = PacketCapture(config.INTERFACE, config.BPF_FILTER, packet_queue, stop_event)
    analyzer = make_engine(monitor)
    writer = PacketWriter(f"logs/capture_{int(time.time())}.pcap")

    sniffer_thread.start()
    print("[*] Run 'python -m ui.dashboard' in another terminal. Press Ctrl+C to stop.")

    try:
        while True:
            try:
                pkt = packet_queue.get(timeout=0.5)
                analyzer.handle_packet(pkt)
                writer.write(pkt)
                packet_queue.task_done()
            except queue.Empty:
                if not sniffer_thread.is_alive():
                    break
                continue
    except KeyboardInterrupt:
        print("\n[*] Stopping capture...")
    finally:
        stop_event.set()
        sniffer_thread.join(timeout=2)
        writer.close()
        print("[*] Capture stopped.")


def run_offline(pcap_file, monitor=None):
    analyzer = make_engine(monitor)
    parser = PcapParser(pcap_file, analyzer)
    count = parser.run()
    analyzer.finish()
    print(f"[*] Total packets: {count}")
    if monitor is not None:
        print(f"[*] Connection changes: {monitor.alert_count}")


def main():
    parser = argparse.ArgumentParser(description="PacketDive network traffic analysis")
    parser.add_argument("-r", "--read", help="Read an offline PCAP instead of capturing traffic")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--learn-baseline", metavar="FILE", help="Build a baseline from --read and exit")
    group.add_argument("--baseline", metavar="FILE", help="Check connections against a saved baseline")
    args = parser.parse_args()
    if args.learn_baseline is not None and not args.read:
        parser.error("--learn-baseline requires --read with a trusted capture")
    try:
        if args.learn_baseline is not None:
            count = learn(args.read, args.learn_baseline)
            print(f"Saved {count} distinct connections to {args.learn_baseline}")
            return
        monitor = None
        if args.baseline is not None:
            monitor = ConnectionMonitor(Baseline.load(args.baseline), log_event)
        os.makedirs("logs", exist_ok=True)
        if args.read is not None:
            run_offline(args.read, monitor)
        else:
            run_live(monitor)
    except (OSError, Scapy_Exception, ValueError) as exc:
        parser.exit(1, f"PacketDive: {exc}\n")


if __name__ == "__main__":
    main()
