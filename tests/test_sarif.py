"""Tests for --sarif output. Stdlib unittest only.

Run: python3 -m unittest discover -s tests -v
"""

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import scanner  # noqa: E402

SCANNER_PY = REPO_ROOT / "scanner.py"


def run_cli(*args, cwd=None):
    """Run scanner.py as a subprocess; return the CompletedProcess."""
    return subprocess.run(
        [sys.executable, str(SCANNER_PY), *args],
        cwd=str(cwd or REPO_ROOT),
        capture_output=True, text=True,
    )


def run_sarif(*args, cwd=None):
    """Run scanner.py --sarif and return (process, parsed document)."""
    proc = run_cli("--sarif", *args, cwd=cwd)
    return proc, json.loads(proc.stdout)


def make_finding(**overrides):
    """A Finding with sensible defaults; override any field."""
    fields = {
        "category": "A05",
        "title": "SQL query built with string concatenation",
        "severity": "high",
        "file": "app.py",
        "line": 10,
        "snippet": 'query = "SELECT * FROM users WHERE id = " + user_id',
        "recommendation": "Use a parameterized query instead of concatenation.",
    }
    fields.update(overrides)
    return scanner.Finding(**fields)


class SarifDocumentTest(unittest.TestCase):
    def test_document_shape(self):
        doc = scanner.build_sarif([], REPO_ROOT)
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(
            doc["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        self.assertEqual(len(doc["runs"]), 1)
        run = doc["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "owasp-top10-scanner")
        self.assertEqual(driver["version"], scanner.VERSION)
        self.assertEqual(
            driver["informationUri"],
            "https://github.com/jeremythomaspeters/owasp-top10-scanner")
        self.assertTrue(driver["rules"])
        self.assertEqual(run["results"], [])
        self.assertIn("SRCROOT", run["originalUriBaseIds"])

    def test_rule_ids_stable_and_unique(self):
        findings = scanner.scan_path(REPO_ROOT / "examples" / "vulnerable.py")
        first = scanner.build_sarif(findings, REPO_ROOT)
        second = scanner.build_sarif(findings, REPO_ROOT)
        first_ids = [r["id"] for r in first["runs"][0]["tool"]["driver"]["rules"]]
        second_ids = [r["id"] for r in second["runs"][0]["tool"]["driver"]["rules"]]
        self.assertEqual(first_ids, second_ids)
        self.assertEqual(len(first_ids), len(set(first_ids)))
        # Rule ids are lowercase slugs: category + title, hyphens only.
        for rule_id in first_ids:
            self.assertEqual(rule_id, rule_id.lower())
            self.assertRegex(rule_id, r"^[a-z0-9]+(-[a-z0-9]+)*$")

    def test_rules_cover_all_checks(self):
        expected = {}
        for checks in scanner.ALL_CHECK_LISTS:
            for category, title, severity, _pattern, rec in checks:
                expected.setdefault((category, title), (severity, rec))
        for category, title, severity, rec in scanner.INLINE_SARIF_RULES:
            expected.setdefault((category, title), (severity, rec))
        rules = scanner.sarif_rules()
        actual = {scanner._sarif_rule_id(c, t) for (c, t) in expected}
        got = {r["id"] for r in rules}
        self.assertEqual(got, actual)
        self.assertEqual(len(rules), len(expected))
        # The inline-only checks (not in any check list) are covered.
        for category, title, _severity, _rec in scanner.INLINE_SARIF_RULES:
            self.assertIn(scanner._sarif_rule_id(category, title), got)

    def test_every_result_rule_id_is_in_rules(self):
        findings = scanner.scan_path(REPO_ROOT / "examples")
        doc = scanner.build_sarif(findings, REPO_ROOT)
        rule_ids = {r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]}
        self.assertTrue(doc["runs"][0]["results"])  # the scan found things
        for result in doc["runs"][0]["results"]:
            self.assertIn(result["ruleId"], rule_ids)


class SarifSeverityTest(unittest.TestCase):
    def test_severity_mapping(self):
        cases = [
            ("critical", "error"), ("high", "error"),
            ("medium", "warning"), ("low", "note"),
        ]
        for severity, level in cases:
            doc = scanner.build_sarif(
                [make_finding(severity=severity)], REPO_ROOT)
            result = doc["runs"][0]["results"][0]
            self.assertEqual(result["level"], level, severity)

    def test_uncertain_finding_capped_at_note(self):
        for severity in ("critical", "high", "medium", "low"):
            doc = scanner.build_sarif(
                [make_finding(severity=severity, confidence="uncertain",
                              note="mentioned in a string")],
                REPO_ROOT)
            result = doc["runs"][0]["results"][0]
            self.assertEqual(result["level"], "note", severity)

    def test_rule_default_level_follows_severity(self):
        rules = {r["id"]: r for r in scanner.sarif_rules()}
        self.assertEqual(
            rules["a05-sql-query-built-with-string-concatenation"]
            ["defaultConfiguration"]["level"], "error")
        self.assertEqual(
            rules["a01-route-without-an-authorization-check"]
            ["defaultConfiguration"]["level"], "warning")


class SarifPropertiesTest(unittest.TestCase):
    def test_confidence_and_note_in_properties(self):
        doc = scanner.build_sarif(
            [make_finding(confidence="uncertain", note="in a string literal")],
            REPO_ROOT)
        props = doc["runs"][0]["results"][0]["properties"]
        self.assertEqual(props["confidence"], "uncertain")
        self.assertEqual(props["note"], "in a string literal")
        self.assertNotIn("ai_verdict", props)

    def test_ai_verdict_in_properties(self):
        doc = scanner.build_sarif(
            [make_finding(ai_verdict="false_positive",
                          ai_reasoning="the match is only in a comment")],
            REPO_ROOT)
        props = doc["runs"][0]["results"][0]["properties"]
        self.assertEqual(props["confidence"], "likely")
        self.assertEqual(props["ai_verdict"], "false_positive")
        self.assertEqual(
            props["ai_reasoning"], "the match is only in a comment")

    def test_ai_verdict_does_not_change_level(self):
        doc = scanner.build_sarif(
            [make_finding(severity="high", ai_verdict="false_positive",
                          ai_reasoning="only in a comment")],
            REPO_ROOT)
        self.assertEqual(doc["runs"][0]["results"][0]["level"], "error")


class SarifLocationsTest(unittest.TestCase):
    def test_relative_locations_for_absolute_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "vuln.py"
            src.write_text(
                'SECRET_KEY = "super-secret-key-123"\n'
                'DEBUG = True\n')
            proc, doc = run_sarif(str(src))
            self.assertEqual(proc.returncode, 1)
            for result in doc["runs"][0]["results"]:
                uri = result["locations"][0]["physicalLocation"][
                    "artifactLocation"]["uri"]
                self.assertFalse(Path(uri).is_absolute(), uri)
                self.assertNotIn(tmp, uri)
                self.assertEqual(uri, "vuln.py")
            base = doc["runs"][0]["originalUriBaseIds"]["SRCROOT"]["uri"]
            self.assertTrue(base.startswith("file://"))
            self.assertIn(tmp, base)

    def test_directory_scan_keeps_subdirectories(self):
        proc, doc = run_sarif("examples/vulnerable.py")
        self.assertEqual(proc.returncode, 1)
        uri = doc["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "vulnerable.py")
        proc, doc = run_sarif("examples")
        self.assertEqual(proc.returncode, 1)
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                for r in doc["runs"][0]["results"]}
        # The scan root is the base, so URIs are relative to examples/.
        self.assertIn("vulnerable.py", uris)
        self.assertIn(".github/workflows/vulnerable.yml", uris)
        self.assertTrue(all(not u.startswith("/") for u in uris))


class SarifCliTest(unittest.TestCase):
    def test_vulnerable_py_matches_text_mode_count(self):
        proc, doc = run_sarif("examples/vulnerable.py")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(len(doc["runs"][0]["results"]), 13)
        text = run_cli("examples/vulnerable.py")
        text_count = len(re.findall(
            r"^\[(CRITICAL|HIGH|MEDIUM|LOW)\]", text.stdout, flags=re.M))
        self.assertEqual(len(doc["runs"][0]["results"]), text_count)
        as_json = run_cli("--json", "examples/vulnerable.py")
        self.assertEqual(
            len(doc["runs"][0]["results"]), len(json.loads(as_json.stdout)))

    def test_secure_py_is_empty_and_clean(self):
        proc, doc = run_sarif("examples/secure.py")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(doc["runs"][0]["results"], [])

    def test_all_secure_examples_are_empty(self):
        examples = REPO_ROOT / "examples"
        secure_files = sorted(examples.glob("secure.*"))
        secure_files += sorted(
            (examples / ".github" / "workflows").glob("secure.*"))
        self.assertTrue(secure_files)  # the glob found files
        for path in secure_files:
            with self.subTest(path=path.name):
                proc, doc = run_sarif(str(path.relative_to(REPO_ROOT)))
                self.assertEqual(proc.returncode, 0, path)
                self.assertEqual(doc["runs"][0]["results"], [], path)

    def test_workflow_yaml_example(self):
        proc, doc = run_sarif("examples/.github/workflows/vulnerable.yml")
        self.assertEqual(proc.returncode, 1)
        results = doc["runs"][0]["results"]
        self.assertEqual(len(results), 8)
        rule_ids = {r["ruleId"] for r in results}
        self.assertIn("a02-workflow-tests-end-of-life-python", rule_ids)

    def test_toml_example(self):
        proc, doc = run_sarif("examples/vulnerable.toml")
        self.assertEqual(proc.returncode, 1)
        results = doc["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0]["ruleId"],
            "a02-requires-python-allows-end-of-life-python")

    def test_min_severity_filters_results(self):
        proc, doc = run_sarif("--min-severity", "high",
                              "examples/vulnerable.py")
        self.assertEqual(proc.returncode, 1)
        as_json = run_cli("--json", "--min-severity", "high",
                          "examples/vulnerable.py")
        self.assertEqual(
            len(doc["runs"][0]["results"]), len(json.loads(as_json.stdout)))

    def test_sarif_and_json_together_is_rejected(self):
        proc = run_cli("--sarif", "--json", "examples/vulnerable.py")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not allowed with", proc.stderr)


if __name__ == "__main__":
    unittest.main()
