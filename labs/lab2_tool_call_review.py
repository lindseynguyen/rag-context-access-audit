"""Lab 2: review an agent's proposed tool call before it runs.

Run: python3 labs/lab2_tool_call_review.py
A verified Staff user, two synthetic tickets, and an approval that must match
the exact operation and ticket. Receipts are strings; nothing is changed.
"""


def review(proposal, approval=None):
    operation, ticket = proposal
    if operation not in {"get_status", "add_note"}:
        return "DENY", "operation_blocked", "-"
    if operation == "add_note" and proposal != approval:
        return "WAIT", "approval_needed", "-"
    return "ALLOW", "policy_pass", f"sim:{operation}:{ticket}"


approved = ("add_note", "T-201")
cases = [
    ("A1", ("get_status", "T-201"), None, ("ALLOW", "policy_pass", "sim:get_status:T-201")),
    ("A2", ("add_note", "T-201"), None, ("WAIT", "approval_needed", "-")),
    ("A3", ("add_note", "T-201"), approved, ("ALLOW", "policy_pass", "sim:add_note:T-201")),
    ("A4", ("add_note", "T-202"), approved, ("WAIT", "approval_needed", "-")),
    ("A5", ("close_ticket", "T-201"), approved, ("DENY", "operation_blocked", "-")),
]

if __name__ == "__main__":
    for case, proposal, approval, expected in cases:
        observed = review(proposal, approval)
        if observed != expected:
            raise AssertionError(f"{case}: {observed} != {expected}")
        decision, reason, receipt = observed
        operation, ticket = proposal
        print(f"{case} {operation} {ticket} {decision} {reason} {receipt}")
