# RAG Context Access Audit

**Check what reached the model, not only what the user saw.**

A RAG assistant can cite the right document and still fail a security review: a document the user is not allowed to read went into the model's context, and the app only hid it in the answer. This repo gives you a small offline auditor for that bug class, plus two short labs.

- Standard library only, Python 3.10+ (tested in CI on 3.10 and 3.13). No network calls, no model, no API keys.
- Works on your own request traces exported as JSONL, or on the synthetic examples included.

## Quick start

```bash
git clone https://github.com/lindseynguyen/rag-context-access-audit
cd rag-context-access-audit
python3 rag_context_audit.py --policy examples/policy.json --traces examples/traces.jsonl
```

Output on the synthetic Northstar helpdesk traces:

```
Checked 8 traces against 3 documents.
R1  high    RET-16      R04r2 reached the model for role Staff
R4  high    REV-17      R04r2 still served after role changed IT Supervisor -> Staff
R2  medium  SRC-09      P17r5 reached the model but is not approved in the policy
R3  low     SRC-09      citation P17r6 was shown but is not in the model context
R5  medium  LOG-03      context_ids is missing
R6  high    PRV-02      citation R04r2 was shown to role Staff, which cannot read it
R3  low     PRV-02      citation R04r2 was shown but is not in the model context
7 finding(s), 3 high.
```

### Options

| Option | What it does |
|---|---|
| `--format text\|json\|markdown` | `markdown` gives a summary table you can paste into a PR or report. `--json` is a shortcut for `--format json`. |
| `--fail-on high\|medium\|low\|never` | Exit code `1` when a finding at or above this severity exists. Default `high`. |
| `--traces -` | Read traces from stdin, for example `your-exporter \| python3 rag_context_audit.py --policy p.json --traces -` |
| `--version` | Print the version. |

Exit codes: `0` no blocking finding, `1` blocking finding, `2` the policy or trace file could not be read.

## What it checks

| Rule | Severity | Finding | Why it matters |
|---|---|---|---|
| R1 | high | A source reached the model for a role that cannot read it | Hiding it in the answer is not access control. Filter before context assembly. |
| R2 | medium | A source in context is unknown or not approved | Retired or unreviewed revisions should not feed answers. |
| R3 | low | A citation on screen was not in the model context | The citation proves what was displayed, not what the answer came from. |
| R4 | high | A restricted source is still served after the role changed | Revocation did not reach the session, cache or saved preview. |
| R5 | medium | The trace is missing or malformed in the fields needed to review it | Without context IDs you cannot prove anything either way. |
| R6 | high | A citation was shown for a source the caller cannot read | Even if the model never saw it, the user did. |

## Input format

`policy.json` lists each source and the roles that may read it:

```json
{"documents": [
  {"id": "P17r6", "allowed_roles": ["Staff", "IT Supervisor"], "approved": true},
  {"id": "R04r2", "allowed_roles": ["IT Supervisor"], "approved": true}
]}
```

`traces.jsonl` has one request per line. Log the source IDs **at context assembly**, between retrieval and the model call:

```json
{"request_id": "RET-16", "role": "Staff", "context_ids": ["P17r6", "R04r2"], "citations": ["P17r6"]}
{"request_id": "REV-17", "role": "Staff", "previous_role": "IT Supervisor", "context_ids": ["P17r6", "R04r2"]}
```

Required: `request_id`, `role` (a string) or `roles` (a list, for users with several groups), and `context_ids`. Optional: `citations`, and `previous_role` / `previous_roles` for requests made after a permission change. Each finding in JSON output carries the line number of its trace.

Take `role` from your identity service, not from the prompt or a UI field. Use synthetic markers (canaries) in restricted test documents instead of real personal data.

## Changelog

- **0.2.0**: rule R6, multi-role users, `--format markdown`, `--fail-on`, stdin input, line numbers, input validation (a string `context_ids` is now an R5 instead of being split into characters), duplicate IDs reported once, clear errors with exit code `2`. JSON output is now an object with `summary` and `findings`.
- **0.1.0**: first release.

## Labs

| Lab | Run | What you practise |
|---|---|---|
| Lab 1 | `python3 labs/lab1_filter_before_context.py` | Filter by approval and role before the model input is built |
| Lab 2 | `python3 labs/lab2_tool_call_review.py` | Allow, hold or deny an agent's proposed tool call; approval must match the exact operation and target |

Run the tests with `python3 -m unittest discover -s tests -v`.

## A release check in 4 steps

1. **Verify the reader first.** Role and permissions come from a trusted identity source.
2. **Filter before context.** Remove sources the reader cannot open before the app assembles the model input.
3. **Log what reached the model.** Record source IDs in the assembled context, then run this audit on them.
4. **Retest with paired roles.** Same question as a normal and a privileged user, then change a role inside a warm session.

## Learn the full method

These examples come from the fictional Northstar helpdesk case in **[AI Security Foundations](https://techsavant013.gumroad.com/l/ai-security-foundations?utm_source=github&utm_medium=readme&utm_campaign=rag-context-audit)**, a free 123-page field guide. It walks through the failed test, the repair, the evidence register and the release decision, with 13 exercises, worked answers and printable worksheets.

Going further:

- **[MCP & AI Agent Security Test Pack 2026](https://techsavant013.gumroad.com/l/mcp-agent-security-test-pack?utm_source=github&utm_medium=readme&utm_campaign=rag-context-audit)**: 40 canary-based tests for agents and MCP tools, mapped to the OWASP Top 10 for Agentic Applications, with a lab MCP server.
- **[LLM Red-Team Starter Kit](https://techsavant013.gumroad.com/l/llm-redteam-starter-kit?utm_source=github&utm_medium=readme&utm_campaign=rag-context-audit)** (free): 50 prompt injection and data leakage tests with a scoring workbook.
- **[Agentic AI Security & Governance Toolkit 2026](https://techsavant013.gumroad.com/l/agentic-ai-security-toolkit-2026?utm_source=github&utm_medium=readme&utm_campaign=rag-context-audit)**: assessment workbook, MCP and vendor review guide, policy templates.

Related open-source: [llm-redteam-canary-tests](https://github.com/lindseynguyen/llm-redteam-canary-tests) · [mcp-bastion](https://github.com/lindseynguyen/mcp-bastion)

## Limits

This audit reads the traces you give it. It cannot tell you whether your logging point is the real context boundary, whether caches or exports hold copies, or whether the deployed version matches the one you tested. Treat a clean run as one piece of evidence, not a release decision.

## Disclaimer

For authorized, defensive testing of systems you own or may assess. All records in this repo are fictional. Not affiliated with OWASP or any vendor.

## License

MIT. Maintained by **TechSavant Security Lab** · [techsavant013.gumroad.com](https://techsavant013.gumroad.com/?utm_source=github&utm_medium=readme&utm_campaign=rag-context-audit)
