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
    BINDINGS = [("escape", "dismiss", "Back"), ("enter", "dismiss", "Back")]
    CSS = "Details { align: center middle; } Details VerticalScroll { width: 85%; height: 80%; border: round cyan; background: $surface; padding: 1 2; }"

    def __init__(self, key, event):
        super().__init__()
        self.key = key
        self.event = event

    def compose(self) -> ComposeResult:
        with VerticalScroll():
            yield Static(f"Event {self.key}   ·   Esc to return")
            for label, field in (("Time (UTC)", "time"), ("Type", "type"), ("Priority", "priority"),
                                 ("Source", "src"), ("Destination", "dst"), ("Evidence", "info")):
                yield Static(Text(f"{label}\n{self.event[field] or '—'}\n"))


class Dashboard(App):
    TITLE = "PacketDive"
    CSS = "Horizontal { height: 3; } Input { width: 2fr; } Select { width: 1fr; } DataTable { height: 1fr; } #status { height: auto; }"
    BINDINGS = [("slash", "search", "Search"), ("p", "previous", "Previous page"),
                ("n", "next", "Next page"), ("g", "latest", "Latest"),
                ("q", "quit", "Quit")]
    page_size = 100

    def __init__(self, path):
        super().__init__()
        self.history = History(path)
        self.page_index = 0
        self.rows = []
        self.count = 0

    def compose(self) -> ComposeResult:
        with Horizontal():
            yield Input(placeholder="Search time, host, type or evidence", id="search")
            yield Select([("All priorities", ""), ("Info", "INFO"), ("Review", "REVIEW"),
                          ("High", "HIGH")], value="", allow_blank=False, id="priority")
        yield DataTable(cursor_type="row", zebra_stripes=True)
        yield Static(id="status")
        yield Footer()

    def on_mount(self):
        table = self.query_one(DataTable)
        table.add_columns("Time (UTC)", "Type", "Priority", "Source", "Destination", "Evidence")
        table.focus()
        self.reload()
        self.set_interval(0.25, self.poll_history)

    def on_unmount(self):
        self.history.db.close()

    def poll_history(self):
        if self.screen is not self.screen_stack[0]:
            return
        try:
            changed = self.history.poll()
        except OSError as exc:
            self.query_one("#status", Static).update(Text(str(exc)))
            return
        if changed:
            self.reload()

    def reload(self):
        table = self.query_one(DataTable)
        if not table.columns:
            return
        query = self.query_one(Input).value
        priority = self.query_one(Select).value
        self.count, self.page_index, rows = self.history.page(query, priority, self.page_index, self.page_size)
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
        pages = max(1, (self.count + self.page_size - 1) // self.page_size)
        self.query_one("#status", Static).update(Text(
            f"{self.history.path.name}   {self.count} matches   Page {self.page_index + 1}/{pages}"
            f"   {self.history.skipped} skipped   Enter: details"))

    def on_input_changed(self):
        self.page_index = 0
        self.query_one(DataTable).move_cursor(row=0, animate=False)
        self.reload()

    def on_select_changed(self):
        self.page_index = 0
        self.query_one(DataTable).move_cursor(row=0, animate=False)
        self.reload()

    def on_input_submitted(self):
        self.query_one(DataTable).focus()

    def action_search(self):
        self.query_one(Input).focus()

    def action_previous(self):
        self.page_index -= 1
        self.reload()

    def action_next(self):
        self.page_index += 1
        self.reload()

    def action_latest(self):
        self.page_index = self.count // self.page_size
        self.reload()
        if self.rows:
            self.query_one(DataTable).move_cursor(row=len(self.rows)-1)

    def on_data_table_row_selected(self, message):
        if self.rows:
            key, event = self.rows[message.cursor_row]
            self.push_screen(Details(key, event))


def main():
    parser = argparse.ArgumentParser(description="Browse PacketDive event history")
    parser.add_argument("--log", type=Path, default=Path(LOG_FILE), help="JSONL timeline to open")
    Dashboard(parser.parse_args().log).run()


if __name__ == "__main__":
    main()
