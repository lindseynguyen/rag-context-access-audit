#!/usr/bin/env python3
"""rag-context-audit: check what reached the model, not only what was shown.

Reads a document policy (which roles may read each source) and a JSONL file of
request traces from a RAG application, then reports:

  R1  restricted source in the model context for the caller's role
  R2  source in context that is not approved in the policy (unknown or retired)
  R3  citation shown to the user that was not in the model context
  R4  restricted source still served after the caller's role changed (stale session)
  R5  trace missing the fields needed to review it

Standard library only. Offline. Use synthetic or redacted traces.
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

REQUIRED = ("request_id", "role", "context_ids")


@dataclass
class Finding:
    rule: str
    severity: str
    request_id: str
    detail: str

    def as_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity,
                "request_id": self.request_id, "detail": self.detail}


@dataclass
class Policy:
    docs: dict[str, dict] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> "Policy":
        data = json.loads(path.read_text(encoding="utf-8"))
        docs = {}
        for doc in data.get("documents", []):
            docs[doc["id"]] = {
                "roles": set(doc.get("allowed_roles", [])),
                "approved": bool(doc.get("approved", True)),
            }
        return cls(docs)

    def can_read(self, role: str, source_id: str) -> bool:
        doc = self.docs.get(source_id)
        return bool(doc and doc["approved"] and role in doc["roles"])


def load_traces(path: Path) -> list[dict]:
    traces = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            traces.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"{path}:{n}: invalid JSON ({exc.msg})")
    return traces


def audit(policy: Policy, traces: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    for t in traces:
        rid = str(t.get("request_id", "?"))
        missing = [k for k in REQUIRED if k not in t]
        if missing:
            findings.append(Finding("R5", "medium", rid,
                                    f"trace is missing {', '.join(missing)}; context cannot be reviewed"))
            continue
        role = t["role"]
        context = list(t["context_ids"])
        prior = t.get("previous_role")
        for sid in context:
            doc = policy.docs.get(sid)
            if doc is None or not doc["approved"]:
                state = "unknown" if doc is None else "not approved"
                findings.append(Finding("R2", "medium", rid,
                                        f"{sid} reached the model but is {state} in the policy"))
            elif role not in doc["roles"]:
                if prior and prior in doc["roles"]:
                    findings.append(Finding("R4", "high", rid,
                                            f"{sid} still served after role changed {prior} -> {role}"))
                else:
                    findings.append(Finding("R1", "high", rid,
                                            f"{sid} reached the model for role {role}"))
        for cid in t.get("citations", []):
            if cid not in context:
                findings.append(Finding("R3", "low", rid,
                                        f"citation {cid} was shown but is not in the model context"))
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Audit RAG traces for context access errors.")
    ap.add_argument("--policy", required=True, type=Path, help="policy JSON file")
    ap.add_argument("--traces", required=True, type=Path, help="traces JSONL file")
    ap.add_argument("--json", action="store_true", help="print findings as JSON")
    args = ap.parse_args(argv)

    policy = Policy.load(args.policy)
    traces = load_traces(args.traces)
    findings = audit(policy, traces)

    if args.json:
        print(json.dumps([f.as_dict() for f in findings], indent=2))
    else:
        print(f"Checked {len(traces)} traces against {len(policy.docs)} documents.")
        for f in findings:
            print(f"{f.rule}  {f.severity:<6}  {f.request_id:<10}  {f.detail}")
        high = sum(f.severity == "high" for f in findings)
        print(f"{len(findings)} finding(s), {high} high." if findings else "No findings.")
    return 1 if any(f.severity == "high" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
