import time
import threading
import queue
import os
import argparse
import json
from pathlib import Path
from scapy.error import Scapy_Exception

from . import config
from .core.replay import Replay
from .core.capture import PacketCapture
from .core.analysis import PacketEngine, log_event
from .core.baseline import Baseline, ConnectionMonitor, learn
from .core.storage import PacketWriter
from .core.pcap_parser import PcapParser


def make_engine(monitor, logger=None):
    engine = PacketEngine(
        config.PORT_SCAN_THRESHOLD, config.SCAN_WINDOW,
        config.ML_CONTAMINATION, config.ML_BATCH_TIME, logger=logger,
    )
    if monitor is not None:
        engine.analyzers.append(monitor)
    return engine


def run_live(monitor=None, interface=None):
    packet_queue = queue.Queue(maxsize=5000)
    stop_event = threading.Event()

    interface = interface or config.INTERFACE
    print(f"[*] Starting capture on {interface or 'default interface'}...")
    sniffer_thread = PacketCapture(interface, config.BPF_FILTER, packet_queue, stop_event)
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
    if sniffer_thread.error is not None:
        raise OSError(f"Capture failed: {sniffer_thread.error}")


def run_offline(pcap_file, baseline=None, case_dir=None):
    folder = Path(case_dir) if case_dir is not None else Path("logs")
    folder.mkdir(exist_ok=case_dir is None)
    timeline = folder / ("events.jsonl" if case_dir is not None else "live_events.jsonl")
    with timeline.open("a", encoding="utf-8", buffering=1) as stream:
        replay = Replay(stream)
        monitor = ConnectionMonitor(baseline, replay.log) if baseline is not None else None
        engine = make_engine(monitor, replay.log)
        count = PcapParser(pcap_file, engine).run(observe=replay.observe)
        engine.finish()
    if case_dir is not None:
        pending = folder / "summary.json.tmp"
        with pending.open("x", encoding="utf-8") as output:
            json.dump(replay.summary(), output, indent=2)
            output.write("\n")
        pending.replace(folder / "summary.json")
        print(f"[*] Case saved in {folder}")
    print(f"[*] Total packets: {count}")
    if monitor is not None:
        print(f"[*] Connection changes: {monitor.alert_count}")


def main():
    parser = argparse.ArgumentParser(description="PacketDive network traffic analysis")
    parser.add_argument("-r", "--read", help="Read an offline PCAP instead of capturing traffic")
    parser.add_argument("--case-dir", metavar="NEW_FOLDER",
                        help="Save a separate timeline and summary for an offline capture")
    parser.add_argument("--interface", metavar="NAME", help="Choose the live capture interface")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--learn-baseline", metavar="FILE", help="Build a baseline from --read and exit")
    group.add_argument("--baseline", metavar="FILE", help="Check connections against a saved baseline")
    args = parser.parse_args()
    if args.interface is not None and args.read is not None:
        parser.error("--interface is only used for live capture")
    if args.learn_baseline is not None and not args.read:
        parser.error("--learn-baseline requires --read with a trusted capture")
    if args.case_dir is not None and (not args.read or args.learn_baseline is not None):
        parser.error("--case-dir requires --read and cannot be used during baseline training")
    try:
        if args.learn_baseline is not None:
            count = learn(args.read, args.learn_baseline)
            print(f"Saved {count} distinct connections to {args.learn_baseline}")
            return
        baseline = Baseline.load(args.baseline) if args.baseline is not None else None
        if args.read is not None:
            run_offline(args.read, baseline, args.case_dir)
        else:
            os.makedirs("logs", exist_ok=True)
            monitor = ConnectionMonitor(baseline, log_event) if baseline is not None else None
            run_live(monitor, args.interface)
    except (OSError, Scapy_Exception, ValueError) as exc:
        parser.exit(1, f"PacketDive: {exc}\n")
