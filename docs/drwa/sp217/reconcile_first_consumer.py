#!/usr/bin/env python3
"""Read-only source-scope supplement to SP2-15 audit 10, not a catalogue rewrite."""
import argparse
import hashlib
import json
from pathlib import Path

ARCH = "RWA/start/RWA_Architecture_v4.2.8.md"
QUAL = "RWA/start/DRWA_Security_and_Qualification_Specification.md"
PLAN = "RWA/start/DRWA_Development_and_Decision_Plan.md"
CAT = "RWA/DRWA_UQ01_Traceability_Catalogue_DRAFT_2026-10-29_r9.md"
AUDIT = "evidence/task_audits/SP2-15/10/SCOPE_CONSISTENCY.json"
PIN = {
    ARCH: "d2f6ea1d4036c32e8778da53f135961de91cf0d8576c930fb0dd76651e1c7831",
    QUAL: "2cbdf029623bcc3e454ec53ecbdd2fb185d6574c1d74f11992365ac596943722",
    PLAN: "09bd4d5928d216a608617473125b8005a5ee648320f6d4a451a6016b4f836076",
    CAT: "2b90c93fd115d529b4b02c7c12d3a4247cd66938ea31bf1e4ca1b950e7a111cc",
}
def sha(b):
    return hashlib.sha256(b).hexdigest()

def norm(s):
    return " ".join(s.split())

def span(lines, lo, hi):
    if not 1 <= lo <= hi <= len(lines):
        raise ValueError("invalid governing-item span")
    return "\n".join(lines[lo-1:hi])

def scope(value, item, qualification_row):
    # Explicit textual evidence is not by itself a semantic applicability ruling.
    if norm(value) in norm(item):
        return "literal-within-own-item"
    if norm(value) in norm(qualification_row):
        return "literal-within-own-qualification-row"
    return "not-owned-text-retain-as-cross-reference-only"

def build(root):
    inputs = {name: (root/name).read_bytes() for name in (*PIN, AUDIT)}
    for name, expected in PIN.items():
        if sha(inputs[name]) != expected:
            raise ValueError("approved/historical input digest mismatch: " + name)
    arch = inputs[ARCH].decode().splitlines()
    qual = inputs[QUAL].decode().splitlines()
    plan = inputs[PLAN].decode().splitlines()
    rows = json.loads(inputs[AUDIT])["rows"]
    ids = {r["binding"] for r in rows}
    if len(rows) != 90 or len(ids) != 54:
        raise ValueError("audit scope differs from recorded census")
    wanted = ids | {"Q-L1455"}
    bindings = {}
    for line in inputs[CAT].decode().splitlines():
        if line.startswith('{"binding":'):
            obj = json.loads(line)
            key = obj["binding"]
            if key in wanted:
                if key in bindings:
                    raise ValueError("duplicate historical binding")
                bindings[key] = obj
    if set(bindings) != wanted:
        raise ValueError("incomplete historical bindings")
    dispositions = []
    for ordinal, row in enumerate(rows, 1):
        record = bindings[row["binding"]]
        lo, hi = record["item"]["start"], record["item"]["end"]
        if [lo, hi] != row["item"] or record["id"] != row["id"] or row["doc"] != Path(ARCH).name:
            raise ValueError("audit binding mismatch")
        item = span(arch, lo, hi)
        if norm(record["quote"]) != norm(item):
            raise ValueError("historic own-item quote drift")
        qr = span(qual, record["catalogue_line"], record["catalogue_line"])
        value = row["value"]
        values = record["first_consumer"]
        values = values if isinstance(values, list) else [values]
        matches = [v for v in values if v.startswith(value)]
        if len(matches) != 1:
            raise ValueError("audit excerpt does not resolve uniquely")
        value = matches[0]
        disposition = scope(value, item, qr)
        dispositions.append({
            "ordinal": ordinal, "binding": row["binding"], "id": row["id"],
            "governing_arch_lines": [lo, hi], "governing_item_sha256": sha(item.encode()),
            "qualification_line": record["catalogue_line"], "qualification_row_sha256": sha(qr.encode()),
            "historical_value_sha256": sha(value.encode()), "disposition": disposition,
            "direct_first_consumer_credit": False,
            "reason": ("Exact own text; carry into slice applicability/review, not automatic operation admission."
                       if disposition.startswith("literal-") else
                       "Exclude as direct first-consumer evidence of this binding; retain source cross-reference and underlying obligation."),
        })
    closure = span(arch, 9698, 9698)
    required = "Resolve the scope wording, programme-level ownership effects and end-to-end redemption outcomes before treating C-N3 as closed."
    if required not in closure or required not in bindings["Q-L1455"]["quote"]:
        raise ValueError("C-N3 closure condition absent")
    return {
        "schema": "sp217-first-consumer-source-scope-v1",
        "input_sha256": {p: sha(b) for p,b in inputs.items()},
        "source_scope_only": True, "semantic_review_required": True,
        "shared_first_use_rule": {"plan_lines":[433,440], "sha256":sha(span(plan,433,440).encode())},
        "audit10": dispositions,
        "cn3": {"binding":"Q-L1455","arch_line":9698,"required_condition":required,
                "source_sha256":sha(closure.encode()),"affected_slices":[7,14],
                "receiving_rows":["SP2-48","SP2-49","SP2-61"],
                "actual_closure_admitted":False},
    }

def validate(root, candidate):
    # Compare every field against independently re-read immutable source inputs.
    # Do not compare only counts or the candidate's own declared status.
    if candidate != build(root):
        raise ValueError("source-scope supplement differs from actual source")
    return True

def main():
    p=argparse.ArgumentParser()
    p.add_argument("programme", type=Path)
    p.add_argument("--check", type=Path)
    args=p.parse_args()
    if args.check:
        validate(args.programme, json.loads(args.check.read_text()))
        print("PASS: exact 90-value scope and C-N3 source-condition readback")
    else:
        print(json.dumps(build(args.programme),indent=2,sort_keys=True))
if __name__ == "__main__":
    main()
