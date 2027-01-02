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
                app.query_one('#search', Input).value = "host-10"
                app.query_one(Select).value = "HIGH"
                await pilot.pause()
                self.assertEqual(app.count, 5)
                await pilot.press("enter", "enter")
                await pilot.pause()
                self.assertEqual(app.screen.event["info"], "[red]host-101[/red]")
                await pilot.press("escape")
                app.query_one('#search', Input).value = "absent"
                await pilot.pause()
                self.assertEqual(table.row_count, 0)

    async def test_pause_refresh_follow_and_related_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "case.jsonl"
            path.write_text(record(0) + record(1))
            app = Dashboard(path, refresh_interval=60)
            async with app.run_test(size=(110, 30)) as pilot:
                app.poll_history()
                self.assertEqual(app.seen_count, 2)
                await pilot.press("space")
                with path.open("a") as output:
                    output.write(record(2))
                app.poll_history()
                self.assertEqual(app.count, 2)
                await pilot.press("r")
                self.assertEqual(app.count - app.seen_count, 1)
                self.assertTrue(app.paused)
                await pilot.press("space", "f")
                self.assertTrue(app.following)
                app.page_size = 3
                with path.open("a") as output:
                    output.write(record(3, "HIGH"))
                app.poll_history()
                self.assertEqual(app.page_index, 1)
                self.assertEqual(app.rows[-1][1]["priority"], "HIGH")
                await pilot.press("enter", "d")
                await pilot.pause()
                self.assertFalse(app.following)
                self.assertEqual(app.query_one("#host", Input).value, "192.0.2.2")
                self.assertEqual(app.count, 4)
                app.query_one("#host", Input).value = "192.0.2"
                await pilot.pause()
                self.assertEqual(app.count, 0)

    async def test_browsing_stops_follow_and_keeps_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_text("".join(record(i) for i in range(5)))
            app = Dashboard(path, refresh_interval=60)
            async with app.run_test() as pilot:
                app.poll_history()
                await pilot.press("f", "up")
                with path.open("a") as output:
                    output.write(record(5))
                app.poll_history()
                self.assertFalse(app.following)
                self.assertEqual(app.query_one(DataTable).cursor_row, 3)
                self.assertEqual(app.count - app.seen_count, 1)
