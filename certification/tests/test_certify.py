#!/usr/bin/env python3
"""Tests for the Independent Agent Certification validator.

Apache-2.0. Standard library only (unittest).

Run from the component root:
    python3 -m unittest discover -s tests -v
or:
    python3 tests/test_certify.py
"""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
CERTIFY = ROOT / "certify.py"
NOW = "2026-12-14T10:54:00Z"

sys.path.insert(0, str(ROOT))
import certify  # noqa: E402


def load(name):
    with (EXAMPLES / name).open(encoding="utf-8") as fh:
        return json.load(fh)


def validate(name, artifact="sample-agent.txt"):
    form = load(name)
    registry = certify.load_registry(EXAMPLES / "registry.example.json")
    rejected = certify.load_rejected(EXAMPLES / "rejected.example.json")
    now = certify.parse_ts(NOW)
    return certify.validate(
        form,
        artifact_path=EXAMPLES / artifact,
        registry=registry,
        rejected=rejected,
        now=now,
    )


class TestValidForm(unittest.TestCase):
    def test_valid_form_passes(self):
        verdict = validate("valid-form.json")
        self.assertTrue(verdict["certifiable"], verdict)
        self.assertEqual(verdict["outcome"], "CERTIFIED")
        self.assertEqual(verdict["rule_codes"], [])

    def test_valid_form_cli_exit_zero(self):
        proc = subprocess.run(
            [sys.executable, str(CERTIFY), "validate",
             str(EXAMPLES / "valid-form.json"),
             "--artifact", str(EXAMPLES / "sample-agent.txt"),
             "--registry", str(EXAMPLES / "registry.example.json"),
             "--rejected", str(EXAMPLES / "rejected.example.json"),
             "--now", NOW],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        verdict = json.loads(proc.stdout)
        self.assertTrue(verdict["certifiable"])

    def test_artifact_hash_is_real(self):
        data = (EXAMPLES / "sample-agent.txt").read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        form = load("valid-form.json")
        self.assertEqual(form["artifact"]["sha256_declared"], digest)
        self.assertEqual(form["artifact"]["sha256_recomputed"], digest)
        self.assertEqual(form["artifact"]["bytes"], len(data))


class TestNegativeFixtures(unittest.TestCase):
    CASES = [
        ("neg-incomplete.json", "R001", "sample-agent.txt"),
        ("neg-self-certification.json", "R002", "sample-agent.txt"),
        ("neg-hash-placeholder.json", "R003", "sample-agent.txt"),
        ("neg-hash-mismatch.json", "R004", "sample-agent.txt"),
        ("neg-no-execution-proof.json", "R005", "sample-agent.txt"),
        ("neg-unknown-examiner.json", "R006", "sample-agent.txt"),
        ("neg-identical-to-rejected.json", "R010", "rejected-agent.txt"),
    ]

    def test_each_negative_rejected_with_expected_code(self):
        for filename, code, artifact in self.CASES:
            with self.subTest(filename=filename):
                verdict = validate(filename, artifact=artifact)
                self.assertFalse(verdict["certifiable"], verdict)
                self.assertEqual(verdict["outcome"], "REJECTED", verdict)
                self.assertIn(code, verdict["rule_codes"], verdict)
                # Each single-rule fixture violates exactly one rule.
                self.assertEqual(verdict["rule_codes"], [code], verdict)

    def test_each_negative_cli_exit_nonzero(self):
        for filename, code, artifact in self.CASES:
            with self.subTest(filename=filename):
                proc = subprocess.run(
                    [sys.executable, str(CERTIFY), "validate",
                     str(EXAMPLES / filename),
                     "--artifact", str(EXAMPLES / artifact),
                     "--registry", str(EXAMPLES / "registry.example.json"),
                     "--rejected", str(EXAMPLES / "rejected.example.json"),
                     "--now", NOW],
                    capture_output=True, text=True)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                verdict = json.loads(proc.stdout)
                self.assertIn(code, verdict["rule_codes"])


class TestFabricatedCase(unittest.TestCase):
    def test_fabricated_case_quarantined(self):
        verdict = validate("neg-fabricated-examiner-case.json")
        self.assertFalse(verdict["certifiable"], verdict)
        self.assertEqual(verdict["outcome"], "QUARANTINE-AUDIT", verdict)
        self.assertIn("R011", verdict["rule_codes"], verdict)
        for code in ("R003", "R005", "R006"):
            self.assertIn(code, verdict["rule_codes"], verdict)
        self.assertGreaterEqual(len(verdict["fabrication_indicators"]), 2)


class TestValidatorUnits(unittest.TestCase):
    def test_placeholder_detection(self):
        for bad in ("0" * 64, "a" * 64, "0123456789abcdef" * 4,
                    "deadbeef" * 8, "not-a-hash", "abc123" * 10 + "abcd"):
            with self.subTest(bad=bad[:16]):
                self.assertTrue(certify.is_placeholder_hash(bad)[0])
        good = hashlib.sha256(b"fictional").hexdigest()
        self.assertFalse(certify.is_placeholder_hash(good)[0])

    def test_rubric_weights_block(self):
        form = load("valid-form.json")
        form["rubric"]["dimensions"][0]["weight"] = 41
        registry = certify.load_registry(EXAMPLES / "registry.example.json")
        verdict = certify.validate(
            form, artifact_path=EXAMPLES / "sample-agent.txt",
            registry=registry, rejected=set(), now=certify.parse_ts(NOW))
        self.assertIn("R007", verdict["rule_codes"])
        self.assertFalse(verdict["certifiable"])

    def test_future_timestamp_block(self):
        form = load("valid-form.json")
        form["executions"][0]["executed_at"] = "2027-06-01T00:00:00Z"
        registry = certify.load_registry(EXAMPLES / "registry.example.json")
        verdict = certify.validate(
            form, artifact_path=EXAMPLES / "sample-agent.txt",
            registry=registry, rejected=set(), now=certify.parse_ts(NOW))
        self.assertIn("R009", verdict["rule_codes"])

    def test_certified_despite_fail_is_contradiction(self):
        form = load("valid-form.json")
        form["executions"][0]["verdict"] = "FAIL"
        form["executions"][0]["obtained"] = "exit code 1 and output mismatch"
        registry = certify.load_registry(EXAMPLES / "registry.example.json")
        verdict = certify.validate(
            form, artifact_path=EXAMPLES / "sample-agent.txt",
            registry=registry, rejected=set(), now=certify.parse_ts(NOW))
        self.assertIn("R012", verdict["rule_codes"])

    def test_missing_registry_blocks(self):
        form = load("valid-form.json")
        verdict = certify.validate(
            form, artifact_path=EXAMPLES / "sample-agent.txt",
            registry=None, rejected=set(), now=certify.parse_ts(NOW))
        self.assertIn("R006", verdict["rule_codes"])
        self.assertFalse(verdict["certifiable"])


class TestSchemaAndSpecFiles(unittest.TestCase):
    def test_schema_is_draft_2020_12_and_parses(self):
        schema = json.loads(
            (ROOT / "schema" / "certification-form.schema.json").read_text())
        self.assertEqual(schema["$schema"],
                         "https://json-schema.org/draft/2020-12/schema")
        for field in ("artifact", "specification", "executions",
                      "rubric", "decision", "audit_trail"):
            self.assertIn(field, schema["properties"])

    def test_valid_form_required_fields_present(self):
        form = load("valid-form.json")
        schema = json.loads(
            (ROOT / "schema" / "certification-form.schema.json").read_text())
        for field in schema["required"]:
            self.assertIn(field, form)


if __name__ == "__main__":
    unittest.main(verbosity=2)
