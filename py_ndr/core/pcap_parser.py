from scapy.all import PcapReader


class PcapParser:
    def __init__(self, filepath, engine):
        self.filepath = filepath
        self.engine = engine

    def run(self, observe=None):
        """Stream packets in file order and return the processed count."""
        count = 0
        with PcapReader(self.filepath) as reader:
            for packet in reader:
                if observe is not None:
                    observe(packet)
                self.engine.handle_packet(packet)
                count += 1
                if count % 5000 == 0:
                    print(f"[*] Processed {count} packets...")
        return count
