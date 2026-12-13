#!/usr/bin/env python3
"""rag-context-audit: check what reached the model, not only what was shown.

Reads a document policy (which roles may read each source) and a JSONL file of
request traces from a RAG application, then reports:

  R1  restricted source in the model context for the caller's roles
  R2  source in context that is unknown or not approved in the policy
  R3  citation shown to the user that was not in the model context
  R4  restricted source still served after the caller's role changed (stale session)
  R5  trace missing or malformed in the fields needed to review it
  R6  citation shown to the user for a source the caller cannot read

Standard library only. Offline. Use synthetic or redacted traces.
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, TextIO

__version__ = "0.2.0"

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
RULES = {
    "R1": ("high", "Restricted source in model context"),
    "R2": ("medium", "Unknown or unapproved source in context"),
    "R3": ("low", "Citation not in model context"),
    "R4": ("high", "Restricted source served after role change"),
    "R5": ("medium", "Trace cannot be reviewed"),
    "R6": ("high", "Citation shown for unreadable source"),
}


class InputError(Exception):
    """Raised for policy or trace files that cannot be used."""


@dataclass
class Finding:
    rule: str
    request_id: str
    detail: str
    line: int | None = None

    @property
    def severity(self) -> str:
        return RULES[self.rule][0]

    def as_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity, "title": RULES[self.rule][1],
                "request_id": self.request_id, "line": self.line, "detail": self.detail}


@dataclass
class Policy:
    docs: dict[str, dict] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> "Policy":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise InputError(f"policy file not found: {path}")
        except json.JSONDecodeError as exc:
            raise InputError(f"{path}: invalid JSON at line {exc.lineno} ({exc.msg})")
        if not isinstance(data, dict) or not isinstance(data.get("documents"), list):
            raise InputError(f"{path}: expected an object with a 'documents' list")
        docs: dict[str, dict] = {}
        for i, doc in enumerate(data["documents"], 1):
            if not isinstance(doc, dict) or not isinstance(doc.get("id"), str) or not doc["id"]:
                raise InputError(f"{path}: document #{i} needs a non-empty string 'id'")
            roles = doc.get("allowed_roles", [])
            if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
                raise InputError(f"{path}: document {doc['id']} 'allowed_roles' must be a list of strings")
            if doc["id"] in docs:
                raise InputError(f"{path}: duplicate document id {doc['id']}")
            docs[doc["id"]] = {"roles": set(roles), "approved": bool(doc.get("approved", True))}
        return cls(docs)

    def state(self, source_id: str) -> str:
        doc = self.docs.get(source_id)
        if doc is None:
            return "unknown"
        return "approved" if doc["approved"] else "not approved"

    def can_read(self, roles: Iterable[str], source_id: str) -> bool:
        doc = self.docs.get(source_id)
        return bool(doc and doc["approved"] and doc["roles"].intersection(roles))


def _roles(value) -> set[str] | None:
    """Accept a role string or a list of role strings; None if malformed."""
    if isinstance(value, str) and value:
        return {value}
    if isinstance(value, list) and value and all(isinstance(v, str) and v for v in value):
        return set(value)
    return None


def _id_list(value) -> list[str] | None:
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return list(dict.fromkeys(value))  # keep order, drop duplicates
    return None


def read_traces(stream: TextIO, name: str = "<traces>") -> Iterator[tuple[int, object]]:
    """Yield (line number, parsed value) for each non-empty, non-comment line."""
    for n, raw in enumerate(stream, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            yield n, json.loads(line)
        except json.JSONDecodeError as exc:
            raise InputError(f"{name}:{n}: invalid JSON ({exc.msg})")


def load_traces(path: Path) -> list[dict]:
    """Return the trace objects in a JSONL file (kept for scripts that import it)."""
    with open(path, encoding="utf-8") as fh:
        return [t for _, t in read_traces(fh, str(path))]


def audit_trace(policy: Policy, trace: object, line: int | None = None) -> list[Finding]:
    if not isinstance(trace, dict):
        return [Finding("R5", "?", "line is not a JSON object", line)]
    rid = str(trace.get("request_id") or "?")
    problems = []
    if "request_id" not in trace:
        problems.append("request_id is missing")
    roles = _roles(trace.get("roles", trace.get("role")))
    if roles is None:
        problems.append("role/roles is missing or not a string or list of strings")
    if "context_ids" not in trace:
        problems.append("context_ids is missing")
    context = _id_list(trace.get("context_ids"))
    if "context_ids" in trace and context is None:
        problems.append("context_ids must be a list of strings")
    citations = _id_list(trace.get("citations", []))
    if citations is None:
        problems.append("citations must be a list of strings")
    previous = None
    if "previous_role" in trace or "previous_roles" in trace:
        previous = _roles(trace.get("previous_roles", trace.get("previous_role")))
        if previous is None:
            problems.append("previous_role/previous_roles is malformed")
    if problems:
        return [Finding("R5", rid, "; ".join(problems), line)]

    findings: list[Finding] = []
    role_text = ", ".join(sorted(roles))
    for sid in context:
        state = policy.state(sid)
        if state != "approved":
            findings.append(Finding("R2", rid, f"{sid} reached the model but is {state} in the policy", line))
        elif not policy.can_read(roles, sid):
            if previous and policy.can_read(previous, sid):
                findings.append(Finding("R4", rid, f"{sid} still served after role changed "
                                        f"{', '.join(sorted(previous))} -> {role_text}", line))
            else:
                findings.append(Finding("R1", rid, f"{sid} reached the model for role {role_text}", line))
    for cid in citations:
        if policy.state(cid) == "approved" and not policy.can_read(roles, cid):
            findings.append(Finding("R6", rid, f"citation {cid} was shown to role {role_text}, "
                                    "which cannot read it", line))
        if cid not in context:
            findings.append(Finding("R3", rid, f"citation {cid} was shown but is not in the model context", line))
    return findings


def audit(policy: Policy, traces: Iterable[object]) -> list[Finding]:
    findings: list[Finding] = []
    for trace in traces:
        findings.extend(audit_trace(policy, trace))
    return findings


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts = {rule: 0 for rule in RULES}
    for f in findings:
        counts[f.rule] += 1
    return counts


def render_text(findings: list[Finding], checked: int, docs: int) -> str:
    out = [f"Checked {checked} traces against {docs} documents."]
    for f in findings:
        out.append(f"{f.rule}  {f.severity:<6}  {f.request_id:<10}  {f.detail}")
    if findings:
        high = sum(f.severity == "high" for f in findings)
        out.append(f"{len(findings)} finding(s), {high} high.")
    else:
        out.append("No findings.")
    return "\n".join(out)


def render_markdown(findings: list[Finding], checked: int, docs: int) -> str:
    counts = summarize(findings)
    out = ["## RAG context access audit", "",
           f"Checked **{checked}** traces against **{docs}** documents.", "",
           "| Rule | Severity | Check | Findings |", "|---|---|---|---|"]
    for rule, (sev, title) in RULES.items():
        out.append(f"| {rule} | {sev} | {title} | {counts[rule]} |")
    if findings:
        out += ["", "| Rule | Request | Line | Detail |", "|---|---|---|---|"]
        for f in findings:
            detail = f.detail.replace("|", "\\|")
            out.append(f"| {f.rule} | {f.request_id} | {f.line or ''} | {detail} |")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Audit RAG traces for context access errors.")
    ap.add_argument("--policy", required=True, type=Path, help="policy JSON file")
    ap.add_argument("--traces", required=True, help="traces JSONL file, or - for stdin")
    ap.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    ap.add_argument("--json", action="store_true", help="shortcut for --format json")
    ap.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="high",
                    help="exit 1 when a finding at or above this severity exists (default: high)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)
    fmt = "json" if args.json else args.format

    try:
        policy = Policy.load(args.policy)
        if args.traces == "-":
            rows = list(read_traces(sys.stdin, "<stdin>"))
        else:
            try:
                with open(args.traces, encoding="utf-8") as fh:
                    rows = list(read_traces(fh, args.traces))
            except FileNotFoundError:
                raise InputError(f"traces file not found: {args.traces}")
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings: list[Finding] = []
    for line, trace in rows:
        findings.extend(audit_trace(policy, trace, line))

    if fmt == "json":
        print(json.dumps({"version": __version__, "checked": len(rows), "documents": len(policy.docs),
                          "summary": summarize(findings),
                          "findings": [f.as_dict() for f in findings]}, indent=2))
    elif fmt == "markdown":
        print(render_markdown(findings, len(rows), len(policy.docs)))
    else:
        print(render_text(findings, len(rows), len(policy.docs)))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
