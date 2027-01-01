"""Write an offline timeline using capture timestamps."""

import json
from collections import Counter


class Replay:
    def __init__(self, stream):
        self.stream = stream
        self.timestamp = None
        self.first = None
        self.last = None
        self.count = 0
        self.types = Counter()
        self.priorities = Counter()

    def observe(self, packet):
        self.timestamp = float(packet.time)
        self.first = self.timestamp if self.first is None else min(self.first, self.timestamp)
        self.last = self.timestamp if self.last is None else max(self.last, self.timestamp)
        self.count += 1

    def log(self, event_type, src, dst, info, priority="INFO"):
        event = {"timestamp": self.timestamp, "type": event_type, "priority": priority,
                 "src": src, "dst": dst, "info": info}
        self.stream.write(json.dumps(event) + "\n")
        self.types[event_type] += 1
        self.priorities[priority] += 1

    def summary(self):
        return {"format_version": 1, "packets": self.count,
                "first_packet_unix": self.first, "last_packet_unix": self.last,
                "events_by_type": dict(self.types), "events_by_priority": dict(self.priorities)}
