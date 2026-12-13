import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from rag_context_audit import (  # noqa: E402
    InputError, Policy, audit, audit_trace, load_traces, main,
)

POLICY = ROOT / "examples" / "policy.json"
TRACES = ROOT / "examples" / "traces.jsonl"


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


class ExampleTraces(unittest.TestCase):
    def setUp(self):
        self.policy = Policy.load(POLICY)
        self.findings = audit(self.policy, load_traces(TRACES))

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

    def test_citation_for_unreadable_source(self):
        self.assertEqual(self.rules_for("PRV-02"), ["R3", "R6"])

    def test_multiple_roles(self):
        self.assertEqual(self.rules_for("MUL-01"), [])


class TraceValidation(unittest.TestCase):
    def setUp(self):
        self.policy = Policy.load(POLICY)

    def rules(self, trace):
        return [f.rule for f in audit_trace(self.policy, trace)]

    def test_context_as_string_is_rejected_not_split(self):
        self.assertEqual(self.rules({"request_id": "x", "role": "Staff", "context_ids": "R04r2"}), ["R5"])

    def test_duplicate_context_ids_reported_once(self):
        t = {"request_id": "x", "role": "Staff", "context_ids": ["R04r2", "R04r2"]}
        self.assertEqual(self.rules(t), ["R1"])

    def test_non_object_line(self):
        self.assertEqual(self.rules(["not", "an", "object"]), ["R5"])

    def test_empty_role(self):
        self.assertEqual(self.rules({"request_id": "x", "role": "", "context_ids": []}), ["R5"])

    def test_previous_roles_list(self):
        t = {"request_id": "x", "role": "Staff", "previous_roles": ["IT Supervisor"], "context_ids": ["R04r2"]}
        self.assertEqual(self.rules(t), ["R4"])


class PolicyValidation(unittest.TestCase):
    def load(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write(text)
        return Policy.load(Path(fh.name))

    def test_missing_id(self):
        with self.assertRaises(InputError):
            self.load('{"documents": [{"allowed_roles": ["Staff"]}]}')

    def test_duplicate_id(self):
        with self.assertRaises(InputError):
            self.load('{"documents": [{"id": "A"}, {"id": "A"}]}')

    def test_bad_roles(self):
        with self.assertRaises(InputError):
            self.load('{"documents": [{"id": "A", "allowed_roles": "Staff"}]}')

    def test_invalid_json(self):
        with self.assertRaises(InputError):
            self.load("{not json")


class Cli(unittest.TestCase):
    def test_exit_code_is_nonzero_on_high(self):
        code, out, _ = run("--policy", str(POLICY), "--traces", str(TRACES))
        self.assertEqual(code, 1)
        self.assertIn("finding(s)", out)

    def test_json_output(self):
        code, out, _ = run("--policy", str(POLICY), "--traces", str(TRACES), "--json")
        data = json.loads(out)
        self.assertEqual(data["checked"], 8)
        self.assertEqual(data["summary"]["R1"], 1)
        self.assertEqual(data["findings"][0]["line"], 2)

    def test_markdown_output(self):
        _, out, _ = run("--policy", str(POLICY), "--traces", str(TRACES), "--format", "markdown")
        self.assertIn("| R6 | high |", out)

    def test_fail_on_never(self):
        code, _, _ = run("--policy", str(POLICY), "--traces", str(TRACES), "--fail-on", "never")
        self.assertEqual(code, 0)

    def test_missing_file_returns_2(self):
        code, _, err = run("--policy", str(POLICY), "--traces", "does-not-exist.jsonl")
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_stdin(self):
        sys_stdin = sys.stdin
        sys.stdin = io.StringIO('{"request_id": "s", "role": "Staff", "context_ids": ["P17r6"]}\n')
        try:
            code, out, _ = run("--policy", str(POLICY), "--traces", "-")
        finally:
            sys.stdin = sys_stdin
        self.assertEqual(code, 0)
        self.assertIn("No findings.", out)


if __name__ == "__main__":
    unittest.main()
