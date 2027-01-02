import json
import tempfile
import unittest
from pathlib import Path

from textual.widgets import DataTable, Input, Select, Static

from py_ndr.ui.dashboard import Dashboard, Details
from py_ndr.ui.history import History


def record(n, priority="INFO"):
    return json.dumps({"timestamp": n, "type": "DNS", "src": "192.0.2.1",
                       "dst": "192.0.2.2", "priority": priority,
                       "info": f"[red]host-{n}[/red]"}) + "\n"


class HistoryTests(unittest.TestCase):
    def test_wait_append_partial_rotate_and_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "live.jsonl"
            history = History(path)
            self.addCleanup(history.db.close)
            self.assertFalse(history.poll())
            path.write_text("[]\n" + record(1) + record(2, "HIGH")[:-1])
            history.poll()
            self.assertEqual(history.page("", "", 0, 2)[0], 1)
            with path.open("a") as output:
                output.write("\n" + "x" * 70000 + "\n")
            history.poll()
            count, _, rows = history.page("HOST-2", "HIGH", 0, 2)
            self.assertEqual(count, 1)
            self.assertEqual(rows[0][1]["info"], "[red]host-2[/red]")
            self.assertEqual(history.skipped, 2)
            path.write_text(record(3))
            history.poll()
            self.assertEqual(history.page("", "", 0, 2)[0], 1)


class DashboardTests(unittest.IsolatedAsyncioTestCase):
    async def test_navigation_search_details_and_live_append(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "case.jsonl"
            path.write_text("".join(record(i, "HIGH" if i % 2 else "INFO") for i in range(110)))
            app = Dashboard(path)
            async with app.run_test(size=(100, 26)) as pilot:
                app.poll_history()
                await pilot.pause()
                table = app.query_one(DataTable)
                self.assertEqual(table.row_count, 100)
                await pilot.press("n", "down", "enter")
                await pilot.pause()
                self.assertIsInstance(app.screen, Details)
                self.assertEqual(app.screen.event["info"], "[red]host-101[/red]")
                with path.open("a") as output:
                    output.write(record(110))
                await pilot.press("escape")
                app.poll_history()
                self.assertEqual(app.page_index, 1)
                self.assertEqual(table.cursor_row, 1)
                await pilot.press("/")
                app.query_one(Input).value = "host-10"
                app.query_one(Select).value = "HIGH"
                await pilot.pause()
                self.assertEqual(app.count, 5)
                await pilot.press("enter", "enter")
                await pilot.pause()
                self.assertEqual(app.screen.event["info"], "[red]host-101[/red]")
                await pilot.press("escape")
                app.query_one(Input).value = "absent"
                await pilot.pause()
                self.assertEqual(table.row_count, 0)
