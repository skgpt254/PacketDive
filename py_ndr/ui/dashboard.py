import argparse
from pathlib import Path

from rich.text import Text
from textual.app import App, ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import DataTable, Footer, Input, Select, Static

from .history import History

LOG_FILE = "logs/live_events.jsonl"


class Details(ModalScreen):
    BINDINGS = [("escape", "dismiss", "Back"), ("enter", "dismiss", "Back"),
                ("s", "source", "Source host"), ("d", "destination", "Destination host")]
    CSS = "Details { align: center middle; } Details VerticalScroll { width: 85%; height: 80%; border: round cyan; background: $surface; padding: 1 2; }"

    def __init__(self, key, event):
        super().__init__()
        self.key = key
        self.event = event

    def action_source(self):
        self.dismiss(self.event["src"])

    def action_destination(self):
        self.dismiss(self.event["dst"])

    def compose(self) -> ComposeResult:
        with VerticalScroll():
            yield Static(f"Event {self.key}   ·   S: source host   D: destination host   Esc: back")
            for label, field in (("Time (UTC)", "time"), ("Type", "type"), ("Priority", "priority"),
                                 ("Source", "src"), ("Destination", "dst"), ("Evidence", "info")):
                yield Static(Text(f"{label}\n{self.event[field] or '—'}\n"))


class Dashboard(App):
    TITLE = "PacketDive"
    CSS = "Horizontal { height: 3; } Input { width: 2fr; } Select { width: 1fr; } DataTable { height: 1fr; } #status { height: auto; }"
    BINDINGS = [("slash", "search", "Search"), ("p", "previous", "Previous page"),
                ("n", "next", "Next page"), ("g", "latest", "Latest"),
                ("space", "pause", "Pause/resume"), ("f", "follow", "Follow"),
                ("r", "refresh", "Refresh"), ("q", "quit", "Quit")]
    page_size = 100

    def __init__(self, path, refresh_interval=0.25):
        super().__init__()
        self.history = History(path)
        self.page_index = 0
        self.rows = []
        self.count = 0
        self.seen_count = None
        self.paused = False
        self.following = False
        self.refresh_interval = refresh_interval

    def compose(self) -> ComposeResult:
        with Horizontal():
            yield Input(placeholder="Search time, host, type or evidence", id="search")
            yield Select([("All priorities", ""), ("Info", "INFO"), ("Review", "REVIEW"),
                          ("High", "HIGH")], value="", allow_blank=False, id="priority")
        yield Input(placeholder="Filter by exact source or destination host", id="host")
        yield DataTable(cursor_type="row", zebra_stripes=True)
        yield Static(id="status")
        yield Footer()

    def on_mount(self):
        table = self.query_one(DataTable)
        table.add_columns("Time (UTC)", "Type", "Priority", "Source", "Destination", "Evidence")
        table.focus()
        self.reload()
        self.set_interval(self.refresh_interval, self.poll_history)

    def on_unmount(self):
        self.history.db.close()

    def poll_history(self):
        if not self.paused:
            self.action_refresh()

    def action_refresh(self):
        if self.screen is not self.screen_stack[0]:
            return
        try:
            changed = self.history.poll()
        except OSError as exc:
            self.query_one("#status", Static).update(Text(str(exc)))
            return
        if changed:
            if self.history.reading_initial:
                self.seen_count = None
            self.reload()

    def reload(self):
        table = self.query_one(DataTable)
        if not table.columns:
            return
        query = self.query_one('#search', Input).value
        priority = self.query_one(Select).value
        if self.following and self.rows and table.cursor_row != len(self.rows) - 1:
            self.following = False
        page = 2**63 - 1 if self.following else self.page_index
        host = self.query_one("#host", Input).value.strip()
        self.count, self.page_index, rows = self.history.page(query, priority, page, self.page_size, host)
        if self.seen_count is None or self.following or self.count < self.seen_count:
            self.seen_count = self.count
        if rows != self.rows:
            position = table.cursor_row
            appended = rows[:len(self.rows)] == self.rows
            start = len(self.rows) if appended else 0
            if not appended:
                table.clear()
            self.rows = rows
            for key, event in rows[start:]:
                cells = [Text(event[k][:90]) for k in ("time", "type", "priority", "src", "dst", "info")]
                table.add_row(*cells, key=str(key))
            if rows and not appended:
                table.move_cursor(row=min(position, len(rows)-1), animate=False)
        if self.following and rows:
            table.move_cursor(row=len(rows) - 1, animate=False)
        pages = max(1, (self.count + self.page_size - 1) // self.page_size)
        self.query_one("#status", Static).update(Text(
            f"{self.history.path.name}   {self.count} matches   Page {self.page_index + 1}/{pages}"
            f"   {self.count - self.seen_count} new   {self.history.skipped} skipped"
            f"   {'Paused' if self.paused else 'Following' if self.following else 'Browsing'}"))

    def reset_filters_view(self):
        self.following = False
        self.seen_count = None
        self.page_index = 0
        self.query_one(DataTable).move_cursor(row=0, animate=False)
        self.reload()

    def on_input_changed(self):
        self.reset_filters_view()

    def on_select_changed(self):
        self.reset_filters_view()

    def on_input_submitted(self):
        self.query_one(DataTable).focus()

    def action_search(self):
        self.query_one('#search', Input).focus()

    def action_previous(self):
        self.following = False
        self.page_index -= 1
        self.reload()

    def action_next(self):
        self.following = False
        self.page_index += 1
        self.reload()

    def action_latest(self):
        self.seen_count = self.count
        self.page_index = self.count // self.page_size
        self.reload()
        if self.rows:
            self.query_one(DataTable).move_cursor(row=len(self.rows)-1)

    def action_pause(self):
        self.paused = not self.paused
        if not self.paused:
            self.poll_history()
        self.reload()

    def action_follow(self):
        if self.following:
            self.following = False
        else:
            self.action_latest()
            self.following = True
        self.reload()

    def filter_host(self, host):
        if host:
            self.query_one("#search", Input).value = ""
            self.query_one(Select).value = ""
            self.query_one("#host", Input).value = host
            self.query_one(DataTable).focus()

    def on_data_table_row_selected(self, message):
        if self.rows:
            key, event = self.rows[message.cursor_row]
            self.following = False
            self.push_screen(Details(key, event), self.filter_host)


def main():
    parser = argparse.ArgumentParser(description="Browse PacketDive event history")
    parser.add_argument("--log", type=Path, default=Path(LOG_FILE), help="JSONL timeline to open")
    parser.add_argument("--refresh-interval", type=float, default=0.25, metavar="SECONDS")
    args = parser.parse_args()
    if not 0.1 <= args.refresh_interval <= 60:
        parser.error("--refresh-interval must be between 0.1 and 60 seconds")
    Dashboard(args.log, args.refresh_interval).run()


if __name__ == "__main__":
    main()
