"""Page through a JSONL file without keeping its contents in memory."""

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


def safe(value):
    return "".join(c if c.isprintable() else " " for c in str(value))


def clock(value):
    try:
        return datetime.fromtimestamp(float(value), timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, ValueError, TypeError, OSError):
        return "Unknown"


class History:
    def __init__(self, path):
        self.path = Path(path)
        self.db = sqlite3.connect("")  # Private temporary database, removed on close.
        self.db.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, kind, priority, src, dst, data, searchable)")
        self.offset = 0
        self.identity = None
        self.skipped = 0
        self.discarding = False
        self.initial_end = 0
        self.reading_initial = False

    def poll(self):
        try:
            stream = self.path.open("rb")
        except FileNotFoundError:
            return False
        with stream, self.db:
            stat = os.fstat(stream.fileno())
            identity = (stat.st_dev, stat.st_ino)
            changed = self.identity != identity or stat.st_size < self.offset
            if changed:
                self.db.execute("DELETE FROM events")
                self.offset = self.skipped = 0
                self.identity = identity
                self.discarding = False
                self.initial_end = stat.st_size
            self.reading_initial = self.offset < self.initial_end
            stream.seek(self.offset)
            for _ in range(500):
                raw = stream.readline(65537)
                if not raw:
                    break
                if self.discarding or len(raw) > 65536:
                    if not self.discarding:
                        self.skipped += 1
                    self.discarding = not raw.endswith(b"\n")
                elif not raw.endswith(b"\n"):
                    break
                else:
                    try:
                        data = json.loads(raw.decode("utf-8"))
                        if not isinstance(data, dict) or not isinstance(data.get("type"), str):
                            raise ValueError()
                        # Show only fields defined by PacketDive's event format.
                        event = {k: safe(data.get(k, "")) for k in ("type", "priority", "src", "dst", "info")}
                        event["time"] = clock(data.get("timestamp"))
                        self.db.execute("INSERT INTO events(kind,priority,src,dst,data,searchable) VALUES(?,?,?,?,?,?)",
                                        (event["type"], event["priority"], event["src"], event["dst"], json.dumps(event),
                                         " ".join(event.values()).casefold()))
                    except (ValueError, RecursionError):
                        self.skipped += 1
                self.offset = stream.tell()
                changed = True
            return changed

    def page(self, query, priority, page, size, host=""):
        sql = " FROM events WHERE instr(searchable, ?) > 0"
        args = [query.strip().casefold()]
        if priority:
            sql += " AND priority = ?"
            args.append(priority)
        if host:
            sql += " AND (src = ? OR dst = ?)"
            args.extend([host, host])
        count = self.db.execute("SELECT COUNT(*)" + sql, args).fetchone()[0]
        page = min(max(0, page), max(0, (count - 1) // size))
        rows = self.db.execute("SELECT id, data" + sql + " ORDER BY id LIMIT ? OFFSET ?",
                               [*args, size, page * size])
        return count, page, [(key, json.loads(raw)) for key, raw in rows]
