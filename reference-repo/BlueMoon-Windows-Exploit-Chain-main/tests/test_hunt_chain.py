import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from tools.hunt_chain import basename, hunt, load_events, normalize, time_near


class ChainHuntTests(unittest.TestCase):
    def event(self, image="C:\\Windows\\System32\\cmd.exe",
              parent="C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
              guid="{a}", parent_guid="{browser}", cmd="cmd /c echo hello",
              time="2026-09-01T12:00:00Z"):
        return normalize({"timestamp_utc": time, "image": image, "parent_image": parent,
                          "process_guid": guid, "parent_process_guid": parent_guid,
                          "command_line": cmd})

    def test_windows_basename_cross_platform(self):
        self.assertEqual(basename(r"C:\Windows\System32\cmd.exe"), "cmd.exe")

    def test_simple_browser_child(self):
        alerts = hunt([self.event()])
        self.assertEqual(len(alerts), 1)
        self.assertFalse(alerts[0]["cve_exploitation_proven"])

    def test_network_operation_in_command_line(self):
        a = hunt([self.event(cmd="cmd.exe /c curl https://example.invalid/payload")])
        self.assertTrue(any("network retrieval" in s for s in a[0]["reasons"]))

    def test_process_guid_correlation(self):
        root = self.event()
        child = self.event(image=r"C:\Windows\System32\curl.exe",
                           parent=r"C:\Windows\System32\cmd.exe",
                           guid="{b}", parent_guid="{a}",
                           cmd="curl https://example.invalid/no-download",
                           time="2026-09-01T12:00:05Z")
        reasons = hunt([root, child])[0]["reasons"]
        self.assertTrue(any("ProcessGuid" in s for s in reasons))

    def test_no_false_guid_join(self):
        root = self.event()
        child = self.event(image="curl.exe", parent="cmd.exe", guid="{b}",
                           parent_guid="{other}", cmd="curl https://example.invalid",
                           time="2026-09-01T12:00:04Z")
        self.assertEqual(len(hunt([root, child])[0]["evidence_ids"]), 1)

    def test_outside_window_not_joined(self):
        root = self.event()
        child = self.event(image="curl.exe", parent="cmd.exe",
                           guid="{b}", parent_guid="{a}",
                           cmd="curl https://example.invalid",
                           time="2026-09-01T12:10:00Z")
        self.assertEqual(len(hunt([root, child])[0]["evidence_ids"]), 1)

    def test_benign_process_does_not_alert(self):
        e = self.event(image=r"C:\Windows\System32\notepad.exe")
        self.assertEqual(hunt([e]), [])

    def test_jsonl_and_array_loaders(self):
        example = {"timestamp_utc": "2026-09-01T12:00:00Z", "image": "notepad.exe"}
        with TemporaryDirectory() as d:
            path = Path(d) / "events.json"
            path.write_text(json.dumps([example]), encoding="utf-8")
            self.assertEqual(len(load_events(str(path))), 1)
            path.write_text(json.dumps(example) + "\n", encoding="utf-8")
            self.assertEqual(len(load_events(str(path))), 1)

    def test_size_limit(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "huge.jsonl"
            with path.open("wb") as f:
                f.truncate(20 * 1024 * 1024 + 1)
            with self.assertRaises(ValueError):
                load_events(str(path))

    def test_malformed_input(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "broken.jsonl"
            path.write_text("{bad json")
            with self.assertRaises(json.JSONDecodeError):
                load_events(str(path))

    def test_time_must_move_forward(self):
        first = self.event(time="2026-09-01T12:00:04Z")
        earlier = self.event(time="2026-09-01T12:00:03Z")
        self.assertFalse(time_near(first, earlier))


if __name__ == "__main__":
    unittest.main()
