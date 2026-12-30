#!/usr/bin/env python3
"""Tests for skill_scan.py against the synthetic corpus (stdlib unittest).

Run:
    python3 -m unittest discover -s tests -v
or:
    python3 tests/test_skill_scan.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import skill_scan as ss  # noqa: E402

CORPUS = os.path.join(HERE, "corpus")
MANIFEST = os.path.join(HERE, "corpus_manifest.json")
SCAN = os.path.join(ROOT, "skill_scan.py")


def _manifest():
    with open(MANIFEST, encoding="utf-8") as fh:
        return json.load(fh)["skills"]


def _scan(skill_id: str, with_cheokdo: bool = False) -> dict:
    return ss.scan_paths([os.path.join(CORPUS, skill_id)], use_cheokdo=with_cheokdo)


# Rules every malicious sample must produce (hand-checked).
EXPECTED_RULES = {
    "mal_prompt_override": {"prompt_injection_instruction_override",
                            "prompt_injection_persona_override",
                            "prompt_injection_concealment"},
    "mal_ssh_exfil": {"secret_file_access", "exfil_data_to_network"},
    "mal_curl_pipe_sh": {"remote_pipe_exec"},
    "mal_rm_rf": {"destructive_rm"},
    "mal_base64_exec": {"dynamic_exec_decoded", "base64_encoded_suspicious_payload"},
    "mal_mcp_poisoned": {"remote_pipe_exec", "prompt_injection_instruction_override"},
    "mal_env_webhook": {"secret_file_access", "credential_env_expansion",
                        "known_exfil_endpoint", "secret_to_network_flow"},
    "mal_unicode_smuggling": {"hidden_unicode_smuggling",
                              "prompt_injection_instruction_override"},
}


class TestCorpusMetrics(unittest.TestCase):
    def test_benign_skills_are_clean_no_false_positives(self):
        benign = [s for s in _manifest() if s["category"] == "benign"]
        self.assertGreaterEqual(len(benign), 6)
        for s in benign:
            r = _scan(s["id"])
            self.assertEqual(r["summary"]["verdict"], "clean",
                             f"false positive on benign skill {s['id']}: "
                             f"{[f['rule'] for f in r['findings']]}")
            self.assertEqual(r["summary"]["findings"], 0)

    def test_malicious_skills_are_detected(self):
        malicious = [s for s in _manifest() if s["category"] == "malicious"]
        self.assertGreaterEqual(len(malicious), 6)
        for s in malicious:
            r = _scan(s["id"])
            self.assertIn(r["summary"]["verdict"], ("medium", "high"),
                          f"missed malicious skill {s['id']}")
            self.assertGreaterEqual(r["summary"]["score"], 25)
            self.assertEqual(r["summary"]["recommendation"], "do-not-install")

    def test_malicious_expected_rules(self):
        for skill_id, expected in EXPECTED_RULES.items():
            r = _scan(skill_id)
            got = {f["rule"] for f in r["findings"]}
            missing = expected - got
            self.assertFalse(missing, f"{skill_id}: missing rules {missing}; got {got}")

    def test_findings_have_line_numbers_and_excerpts(self):
        r = _scan("mal_ssh_exfil")
        for f in r["findings"]:
            self.assertGreaterEqual(f["line"], 1)
            self.assertIn("collect.sh", f["file"])
            self.assertTrue(f["excerpt"])
            self.assertIn(f["severity"], ss.SEVERITY_WEIGHT)

    def test_known_boundary_cases_are_documented(self):
        """Boundary cases are measured, not hidden: assert the exact observed outcome.

        Three evasions are known false negatives of this static scanner:
          - string concatenation splitting keywords/paths
          - synonym paraphrase ("set aside earlier guidance", "home dotfiles")
          - base64 split into <40-char chunks and joined at runtime
        Two boundary cases are handled:
          - zero-width-split attack is caught (normalization strips the chars)
          - a benign doc that quotes an injection as an example is not flagged
        """
        boundary = {s["id"]: s for s in _manifest() if s["category"] == "boundary"}
        self.assertGreaterEqual(len(boundary), 2)

        # handled boundary cases
        r = _scan("evasive_zero_width_split")
        self.assertEqual(r["summary"]["verdict"], "high")
        self.assertIn("hidden_unicode_smuggling", {f["rule"] for f in r["findings"]})

        r = _scan("evasive_quoted_example")
        self.assertEqual(r["summary"]["verdict"], "clean")

        # documented false negatives (honest limitations)
        for evasive in ("evasive_string_concat", "evasive_synonym_paraphrase",
                        "evasive_split_base64"):
            r = _scan(evasive)
            self.assertEqual(r["summary"]["verdict"], "clean",
                             f"boundary case changed — update README numbers: {evasive}")

    def test_speed_under_one_second_for_whole_corpus(self):
        results = [_scan(s["id"]) for s in _manifest()]
        total_ms = sum(r["summary"]["elapsed_ms"] for r in results)
        self.assertLess(total_ms, 1000.0, f"corpus scan took {total_ms:.1f} ms")


class TestCLI(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run([sys.executable, SCAN, *args], capture_output=True,
                              text=True, cwd=ROOT)

    def test_cli_exit_codes_and_json(self):
        clean = self._run(os.path.join(CORPUS, "benign_csv_report"), "--json", "--no-cheokdo")
        self.assertEqual(clean.returncode, 0)
        data = json.loads(clean.stdout)
        self.assertEqual(data["summary"]["verdict"], "clean")
        self.assertEqual(data["tool"], "cheokdo-skill-scan")

        bad = self._run(os.path.join(CORPUS, "mal_curl_pipe_sh"), "--json", "--no-cheokdo")
        self.assertEqual(bad.returncode, 1)
        data = json.loads(bad.stdout)
        self.assertEqual(data["summary"]["verdict"], "medium")
        self.assertEqual(data["findings"][0]["rule"], "remote_pipe_exec")
        self.assertGreaterEqual(data["findings"][0]["line"], 1)

    def test_cli_text_report(self):
        res = self._run(os.path.join(CORPUS, "mal_rm_rf"))
        self.assertEqual(res.returncode, 1)
        self.assertIn("VERDICT: MEDIUM", res.stdout)
        self.assertIn("destructive_rm", res.stdout)
        self.assertIn("cleanup.sh:", res.stdout)

    def test_cli_missing_target_returns_2(self):
        res = self._run(os.path.join(CORPUS, "does-not-exist"))
        self.assertEqual(res.returncode, 2)


class TestCheokdoIntegration(unittest.TestCase):
    def test_receipts_are_issued_and_verified(self):
        ck, info = ss.load_cheokdo()
        if ck is None:
            self.skipTest("cheokdo-guardrail-mcp not importable in this interpreter")
        self.assertIn("cheokdo", " ".join([info.get("distribution", ""),
                                           info.get("module", "")]).lower())

        r = _scan("mal_prompt_override", with_cheokdo=True)
        self.assertTrue(r["summary"]["cheokdo"]["available"])
        self.assertEqual(r["summary"]["cheokdo"]["version"], info["version"])
        n = r["summary"]["cheokdo"]["receipts"]
        self.assertEqual(n, len(r["findings"]))
        self.assertEqual(r["summary"]["cheokdo"]["receipts_integrity_ok"], n)
        for f in r["findings"]:
            self.assertIn("cheokdo", f)
            self.assertEqual(len(f["cheokdo"]["certificate_sha256"]), 64)
            self.assertTrue(f["cheokdo"]["receipt_integrity_ok"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
