import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from rag_context_audit import Policy, audit, load_traces, main  # noqa: E402


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.policy = Policy.load(ROOT / "examples" / "policy.json")
        self.findings = audit(self.policy, load_traces(ROOT / "examples" / "traces.jsonl"))

    def rules_for(self, rid):
        return sorted(f.rule for f in self.findings if f.request_id == rid)

    def test_restricted_source_for_staff(self):
        self.assertEqual(self.rules_for("RET-16"), ["R1"])

    def test_clean_traces(self):
        self.assertEqual(self.rules_for("RET-17A"), [])
        self.assertEqual(self.rules_for("RET-17B"), [])

    def test_stale_session_after_role_change(self):
        self.assertEqual(self.rules_for("REV-17"), ["R4"])

    def test_retired_source_and_citation_mismatch(self):
        self.assertEqual(self.rules_for("SRC-09"), ["R2", "R3"])

    def test_missing_context_field(self):
        self.assertEqual(self.rules_for("LOG-03"), ["R5"])

    def test_exit_code_is_nonzero_on_high(self):
        code = main(["--policy", str(ROOT / "examples" / "policy.json"),
                     "--traces", str(ROOT / "examples" / "traces.jsonl"), "--json"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
