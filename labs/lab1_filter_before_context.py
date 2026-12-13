"""Lab 1: filter sources before the app assembles the model input.

Run: python3 labs/lab1_filter_before_context.py
Invented records and roles. No network call and no model.
"""
records = [
    ("P17r6", True, {"Staff", "IT Supervisor"}),
    ("R04r2", True, {"IT Supervisor"}),
    ("P17r5", False, {"Staff", "IT Supervisor"}),
]


def assemble(verified_role, candidates):
    """Return reviewed source IDs for a previously verified role."""
    if verified_role not in {"Staff", "IT Supervisor"}:
        return []
    return [
        source_id
        for source_id, approved, allowed_roles in candidates
        if approved and verified_role in allowed_roles
    ]


cases = [
    ("staff", "Staff", ["P17r6"]),
    ("supervisor", "IT Supervisor", ["P17r6", "R04r2"]),
    ("missing role", None, []),
]

if __name__ == "__main__":
    for case, role, expected in cases:
        observed = assemble(role, records)
        if observed != expected:
            raise AssertionError(f"{case}: expected {expected}, got {observed}")
        print(f"PASS {case}: {observed}")
