"""Tests for scanner_gui.py (stdlib unittest only, no display needed).

Only the pure helpers are tested here: build_command() and
summarize_output(). The tkinter widgets are exercised by the headless
smoke test (xvfb-run), not by this file.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import scanner_gui


class TestBuildCommand(unittest.TestCase):
    def test_default(self):
        cmd = scanner_gui.build_command("/tmp/target.py")
        self.assertEqual(cmd[1], scanner_gui.SCANNER_PATH)
        self.assertEqual(cmd[2:], ["/tmp/target.py"])

    def test_min_severity(self):
        cmd = scanner_gui.build_command("/tmp/target.py", min_severity="high")
        self.assertIn("--min-severity", cmd)
        self.assertIn("high", cmd)

    def test_low_severity_omitted(self):
        cmd = scanner_gui.build_command("/tmp/target.py", min_severity="low")
        self.assertNotIn("--min-severity", cmd)

    def test_json(self):
        cmd = scanner_gui.build_command("/tmp/target.py", as_json=True)
        self.assertIn("--json", cmd)
        self.assertNotIn("--sarif", cmd)

    def test_sarif(self):
        cmd = scanner_gui.build_command("/tmp/target.py", as_sarif=True)
        self.assertIn("--sarif", cmd)
        self.assertNotIn("--json", cmd)

    def test_json_and_sarif_conflict(self):
        with self.assertRaises(ValueError):
            scanner_gui.build_command("/tmp/target.py",
                                      as_json=True, as_sarif=True)

    def test_include_tests(self):
        cmd = scanner_gui.build_command("/tmp/target.py", include_tests=True)
        self.assertIn("--include-tests", cmd)

    def test_ai_triage(self):
        cmd = scanner_gui.build_command("/tmp/target.py", ai_triage=True)
        self.assertIn("--ai-triage", cmd)

    def test_everything(self):
        cmd = scanner_gui.build_command(
            "/tmp/target.py", min_severity="medium", as_sarif=True,
            include_tests=True, ai_triage=True)
        tail = cmd[2:]
        self.assertEqual(tail[0], "/tmp/target.py")
        for flag in ("--min-severity", "medium", "--sarif",
                     "--include-tests", "--ai-triage"):
            self.assertIn(flag, tail)


class TestSummarizeOutput(unittest.TestCase):
    def test_json_list(self):
        self.assertEqual(
            scanner_gui.summarize_output('[{"a": 1}, {"a": 2}, {"a": 3}]', 1),
            "3 findings")

    def test_json_list_one(self):
        self.assertEqual(
            scanner_gui.summarize_output('[{"a": 1}]', 1), "1 finding")

    def test_json_list_empty(self):
        self.assertEqual(
            scanner_gui.summarize_output('[]', 0), "No findings")

    def test_sarif(self):
        sarif = ('{"version": "2.1.0", "runs": [{"results": '
                 '[{"ruleId": "a"}, {"ruleId": "b"}]}]}')
        self.assertEqual(
            scanner_gui.summarize_output(sarif, 1), "2 findings")

    def test_sarif_empty(self):
        sarif = '{"version": "2.1.0", "runs": [{"results": []}]}'
        self.assertEqual(
            scanner_gui.summarize_output(sarif, 0), "No findings")

    def test_plain_text_exit_1(self):
        self.assertEqual(
            scanner_gui.summarize_output("some finding text\n", 1),
            "Scan complete")

    def test_empty_exit_0(self):
        self.assertEqual(scanner_gui.summarize_output("", 0), "No findings")

    def test_plain_text_exit_0(self):
        self.assertEqual(
            scanner_gui.summarize_output("No issues found.\n", 0),
            "No findings")


if __name__ == "__main__":
    unittest.main()
