#!/usr/bin/env python3
"""Inert format oracle only. No native proof, writer, signature or state access."""
from hashlib import blake2b
import json
from pathlib import Path
import re


def need(condition, refusal):
    if not condition:
        raise ValueError(refusal)


def h(raw):
    return blake2b(raw, digest_size=32).digest()


def num(value, size=8):
    return value.to_bytes(size, "big")


def varint(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return bytes(out)


def batch(*fields):
    return b"".join(b"\x0a" + varint(len(x)) + x for x in fields)


def parse(raw, count=None):
    # Proposed fixture limits, not released/native limits.
    need(0 < len(raw) <= 4096, "frame-size")
    fields = []
    i = 0
    while i < len(raw):
        need(raw[i] == 10, "wire-tag")
        i += 1
        start = i
        size = shift = 0
        while True:
            need(i < len(raw) and shift < 28, "wire-length")
            b = raw[i]
            i += 1
            size |= (b & 127) << shift
            if b < 128:
                break
            shift += 7
        need(raw[start:i] == varint(size), "wire-noncanonical")
        need(size <= 2048, "field-size")
        need(i + size <= len(raw), "wire-truncated")
        fields.append(raw[i:i+size])
        i += size
    need(count is None or len(fields) == count, "field-count")
    need(batch(*fields) == raw, "wire-noncanonical")
    return fields


def u(raw, size=8):
    need(len(raw) == size, "integer-width")
    return int.from_bytes(raw, "big")


def boolean(raw):
    need(raw in (b"\x00", b"\x01"), "boolean")
    return raw == b"\x01"


def digest(raw):
    need(len(raw) == 32, "hash-width")
    return raw.hex()


def identity(token, wallet):
    need(re.fullmatch(rb"[A-Z0-9]{3,10}-[a-f0-9]{6}", token) is not None, "token-format")
    need(len(wallet) == 32, "wallet-width")


def hx(ctx, name):
    return bytes.fromhex(ctx[name])


PROFILE_PREFIX = b"ELRONDDRWA@holderProfile@experimental1@"
DECISION_PREFIX = b"DRWA@holderDecision@experimental1@"
EMERGENCY_PREFIX = b"DRWA@emergencyHead@experimental1@"
P = b"ELRONDDRWA@head@"
ELIG = b"EligibilityDecision"
CRIME = b"FinancialCrimeDecision"
FIRST = b"DRWA/FIRST_RECORD/experimental1"
CDA = b"Compliance Decision Authority"
FCA = b"Financial-Crime Authority"
UINT64_MAX = (1 << 64) - 1


def key(kind, ctx):
    token, wallet = hx(ctx, "token"), hx(ctx, "wallet")
    if kind == "profile":
        return PROFILE_PREFIX + batch(wallet)
    if kind == "emergency":
        return EMERGENCY_PREFIX + batch(token, b"HOLDER", wallet)
    class_name = {"eligibility": ELIG, "financial_crime": CRIME}[kind]
    return DECISION_PREFIX + batch(class_name, token, wallet)


def final(k):
    return P + b"final@" + batch(k)


def pending(k):
    return P + b"pending@" + batch(k)


def profile(raw, ctx):
    marked, epoch = parse(raw, 2)
    need(boolean(marked), "unmarked-stored")
    n = u(epoch)
    if ctx.get("initialize"):
        need(n == 0, "first-control-epoch")
    if ctx.get("expected_control") is not None:
        need(n == ctx["expected_control"], "control-epoch")
    return {"marked": True, "control_epoch": n}


def common_decision(fields, ctx):
    token, wallet, ceb, version, control = fields[:5]
    identity(token, wallet)
    ceb, version, control = u(ceb), u(version), u(control)
    need(ceb != 0, "zero-ceb")
    need(version != 0, "zero-version")
    need(token == hx(ctx, "token") and wallet == hx(ctx, "wallet"), "subject-binding")
    need(ceb == ctx["ceb_epoch"], "ceb-binding")
    need(control == ctx["control_epoch"], "control-epoch")
    need(ctx["marked"] and ctx["eoa"], "holder-profile")
    if ctx["mode"] in ("source", "destination"):
        need(ctx["profile_committed"], "holder-profile-not-committed")
    return {"token": token.hex(), "wallet": wallet.hex(), "ceb_epoch": ceb,
            "version": version, "control_epoch": control}


def eligibility(raw, ctx):
    f = parse(raw, 14)
    out = common_decision(f, ctx)
    flags = [boolean(x) for x in f[5:10]]
    start, end = u(f[10]), u(f[11])
    dc, authority = digest(f[12]), u(f[13])
    need(authority == ctx["authority_version"], "authority-version")
    need(end > start, "eligibility-window")
    need(ctx["eligibility_cap"] > 0 and end - start <= ctx["eligibility_cap"], "eligibility-cap")
    out.update(zip(("may_hold", "may_send", "may_receive", "transfer_locked", "receive_locked"), flags))
    out.update({"valid_from": start, "valid_until": end, "commitment": dc, "authority_version": authority})
    if ctx["mode"] in ("source", "destination"):
        need(ctx["canonical_final"], "not-final")
        need(start <= ctx["time"] <= end, "eligibility-time")
        hold, send, receive, locked, receive_locked = flags
        if ctx["mode"] == "source":
            need(isinstance(ctx["source_must_hold"], bool), "missing-source-policy")
            need(send and not locked and (hold or not ctx["source_must_hold"]), "source-eligibility")
        else:
            need(hold and receive and not receive_locked, "destination-eligibility")
    return out


def financial_crime(raw, ctx):
    f = parse(raw, 9)
    out = common_decision(f, ctx)
    cleared, expiry = boolean(f[5]), u(f[6])
    dc, authority = digest(f[7]), u(f[8])
    need(authority == ctx["authority_version"], "authority-version")
    if ctx["mode"] == "write":
        need(expiry > ctx["time"], "clearance-write-expiry")
        need(ctx["clearance_cap"] > 0 and expiry - ctx["time"] <= ctx["clearance_cap"], "clearance-cap")
    else:
        need(ctx["canonical_final"], "not-final")
        need(cleared and ctx["time"] <= expiry, "financial-crime-denial")
    out.update(cleared=cleared, clearance_valid_until=expiry, commitment=dc, authority_version=authority)
    return out


def network(ctx):
    return h(b"DRWA/NETWORK/v1" + hx(ctx, "chain_id") + hx(ctx, "genesis_hash"))


def emergency(raw, ctx):
    f = parse(raw, 11)
    identity(f[0], f[2])
    need(f[0] == hx(ctx, "token") and f[2] == hx(ctx, "wallet"), "subject-binding")
    need(f[1] == b"HOLDER", "scope-kind")
    need(f[3] == hx(ctx, "profile_id"), "profile-binding")
    version, mask, active = u(f[4]), u(f[6]), boolean(f[7])
    rid, authority = digest(f[5]), u(f[8])
    need(version >= 1, "zero-version")
    need(mask & ~0x1c0 == 0, "restriction-mask")
    need(active == (mask != 0), "restriction-active")
    need(all(len(x) in (0, 8) for x in f[9:]), "optional-time-width")
    need(not f[9] and not f[10], "optional-time-profile")
    domain = batch(network(ctx), EMERGENCY_PREFIX)
    expected_id = h(batch(domain, key("emergency", ctx), f[4], f[6], f[8]))
    need(bytes.fromhex(rid) == expected_id, "restriction-id")
    if ctx["mode"] in ("source", "destination"):
        need(ctx["canonical_final"] and ctx["head_present"], "missing-current-head")
        bit = 0x40 if ctx["mode"] == "source" else 0x80
        need(not mask & bit, "holder-restriction")
    return {"token": f[0].hex(), "scope": "HOLDER", "wallet": f[2].hex(), "profile_id": f[3].hex(),
            "version": version, "restriction_id": rid, "mask": mask, "active": active,
            "authority_version": authority, "activated_at_ms": None, "lifted_at_ms": None}


def check_key(raw, ctx):
    k = key(ctx["record_kind"], ctx)
    form = ctx["key_form"]
    want = {"logical": k, "final": final(k), "pending": pending(k)}[form]
    need(raw == want, "storage-key")
    return {"key_hex": want.hex()}


def first(raw, ctx):
    tag, k, shard, header, accounts, data, keys, pid = parse(raw, 8)
    need(tag == FIRST, "first-tag")
    want = key(ctx["record_kind"], ctx)
    need(k == want, "first-key")
    need(u(shard, 4) == ctx["shard"], "first-shard")
    for x, name in [(header, "header_hash"), (accounts, "accounts_root"), (data, "system_data_root")]:
        digest(x)
        need(x == hx(ctx, name), "first-root-binding")
    need(pid == hx(ctx, "profile_id"), "profile-binding")
    expected_keys = [want] if ctx["record_kind"] == "profile" else [final(want), pending(want)]
    need(parse(keys) == expected_keys, "first-keys")
    # The following are synthetic *external* premises, never decoded claims.
    for name in ("authenticated_root", "system_account_present", "complete_native_state", "initialized_lineage",
                 "retention_verified", "writer_inventory_verified", "restart_verified", "journal_rechecked"):
        need(ctx[name], "first-" + name)
    need(all(x.hex() in ctx["absent_keys"] for x in expected_keys), "first-present-key")
    return {"logical_key": want.hex(), "shard": ctx["shard"], "keys": [x.hex() for x in expected_keys],
            "result": "descriptor-and-inert-premises-only"}


def cas(version, prev, ctx):
    p = ctx["prior_version"]
    if p is None:
        need(ctx["first_proved"], "missing-first-proof")
        need(not prev and version == 1, "first-version-predecessor")
    else:
        need(p < UINT64_MAX, "version-overflow")
        need(prev == hx(ctx, "prior_hash"), "predecessor")
        need(version == p + 1, "successor-version")
    need(not ctx["pending_occupied"], "pending-occupied")
    need(ctx["journal_rechecked"], "cas-recheck")


def envelope(raw, ctx):
    k, ver, prev, body, origin = parse(raw, 5)
    version = u(ver)
    need(k == key(ctx["record_kind"], ctx), "storage-key")
    need(len(prev) in (0, 32), "predecessor-width")
    digest(origin)
    need(origin == hx(ctx, "origin"), "origin-binding")
    cas(version, prev, ctx)
    if ctx["record_kind"] == "emergency":
        decoded = emergency_candidate(body, ctx)
        body_version = decoded["head"]["version"]
    else:
        decoded = DECODERS[ctx["record_kind"]](body, ctx)
        body_version = decoded["version"]
    need(body_version == version, "body-version")
    return {"key": k.hex(), "version": version, "predecessor": prev.hex(), "origin": origin.hex(), "body": decoded}


def emergency_candidate(raw, ctx):
    f = parse(raw, 10)
    head = emergency(f[0], ctx)
    op, pv, pid, epoch = f[1], u(f[2]), f[3], u(f[4])
    digest(f[5])
    need(epoch == ctx["ceb_epoch"] and f[5] == hx(ctx, "ceb_hash"), "ceb-binding")
    need(f[6] == hx(ctx, "profile_id"), "profile-binding")
    need(f[7] == ctx["lifecycle"].encode() and f[8] == ctx["plane"].encode(), "native-context")
    need(ctx["lifecycle"] not in ("WIND_DOWN_SEALED", "RETIRED"), "terminal-seal")
    need(bool(f[9]), "authorization-missing")
    if ctx["prior_version"] is None:
        need(ctx["first_proved"], "missing-first-proof")
        need(ctx["plane"] == "NORMAL" or (ctx["plane"] == "FAIL_SAFE" and op == b"add"),
             "emergency-inception-plane")
        need(op == b"initialize" and pv == 0 and not pid and head["version"] == 1 and not head["active"],
             "emergency-inception")
    else:
        p = ctx["prior_version"]
        need(p < UINT64_MAX and pv == p and pid == hx(ctx, "prior_restriction_id") and head["version"] == p+1,
             "emergency-predecessor")
        need(head["profile_id"] == ctx["prior_profile_id"], "emergency-profile-changed")
        old, new = ctx["prior_mask"], head["mask"]
        if op == b"add":
            need(new != 0 and new & old == old, "emergency-not-additive")
        elif op == b"release":
            need(ctx["plane"] == "NORMAL", "fail-safe-release")
            need(old != new and old & new == new and old != 0, "emergency-not-narrowing")
        else:
            need(False, "emergency-operation")
    need(not ctx["pending_occupied"], "pending-occupied")
    need(ctx["journal_rechecked"], "cas-recheck")
    return {"head": head, "operation": op.decode(), "previous_version": pv,
            "previous_id": pid.hex(), "result": "shape-and-inert-context-only"}


def cert_window(nb, until, ctx):
    need(until >= nb, "certificate-window")
    need(ctx["certificate_cap"] > 0 and until - nb <= ctx["certificate_cap"], "certificate-cap")
    need(nb <= ctx["time"] <= until, "certificate-time")


def certificate_body(raw, ctx):
    f = parse(raw, 17)
    k = key(ctx["record_kind"], ctx)
    role = CDA if ctx["record_kind"] == "eligibility" else FCA
    prior = ctx["prior_version"] if ctx["prior_version"] is not None else 0
    prev = hx(ctx, "prior_hash") if ctx["prior_version"] is not None else b""
    body = hx(ctx, "certified_body")
    # Derived from the independent expected fixture context, not presented bytes.
    d = h(batch(k, num(ctx["ceb_epoch"]), hx(ctx, "ceb_hash"), hx(ctx, "dependency_hash"),
                num(prior), prev, body))
    expected_kind = batch(num(21, 4), num(1, 4), b"writer", num(0, 4), role,
                          num(ctx["shard"], 4), num(ctx["shard"], 4), d, hx(ctx, "owner"))
    expected = [
        (0, b"DRWA/CERTIFICATE_BODY/experimental1", "certificate-tag"),
        (1, network(ctx), "certificate-network"),
        (2, b"DRWA/SCOPED_AUTHORITY/experimental1", "certificate-operation"),
        (3, num(1), "certificate-version"),
        (4, role, "certificate-role"),
        (5, hx(ctx, "scope"), "certificate-scope"),
        (6, batch(k), "certificate-subject"),
        (7, expected_kind, "certificate-kind"),
        (8, d, "certificate-payload"),
        (9, hx(ctx, "set_id"), "certificate-set-id"),
        (10, num(ctx["authority_version"]), "certificate-set-version"),
        (11, hx(ctx, "set_hash"), "certificate-set-hash"),
        (12, num(ctx["set_predecessor_version"]), "certificate-set-predecessor-version"),
        (13, hx(ctx, "set_predecessor_hash"), "certificate-set-predecessor-hash"),
        (16, num(prior), "certificate-nonce"),
    ]
    for i, want, error in expected:
        need(f[i] == want, error)
    nb, until = u(f[14]), u(f[15])
    cert_window(nb, until, ctx)
    # Abstract admission premises; native owner must prove every one.
    need(ctx["complete_dependencies"] and ctx["current_ceb_resolved"], "current-dependency")
    need(ctx["plane"] == "NORMAL" and not ctx["recovery_fence"], "writer-plane-fence")
    life, activation = ctx["lifecycle"], ctx["activation"]
    admitted = (activation == "Active" and
                (life in ("SETUP_SEALED", "OPEN") or
                 (life == "SETUP" and ctx["setup_ready"]) or
                 (life == "REQUALIFYING" and ctx["currentized"]))) or (
                activation == "WindDownDeny" and life == "WIND_DOWN" and ctx["closure_needed"])
    need(admitted, "writer-lifecycle")
    need(ctx["native_route"], "writer-route")
    need(ctx["qualified_authority"], "writer-authority")
    decoded = DECODERS[ctx["record_kind"]](body, ctx)
    cas(decoded["version"], prev, ctx)
    return {"digest": d.hex(), "role": role.decode(), "subject": k.hex(), "nonce": prior,
            "not_before": nb, "valid_until": until, "result": "binding-only-no-signature"}


def proof_shape(raw, ctx):
    f = parse(raw, 7)
    need(f[0] == hx(ctx, "set_id"), "certificate-set-id")
    need(f[1] == hx(ctx, "set_hash"), "certificate-set-hash")
    need(u(f[2]) == ctx["authority_version"], "certificate-set-version")
    cert_window(u(f[3]), u(f[4]), ctx)
    indices = [u(x) for x in parse(f[5])]
    sigs = parse(f[6])
    n, m = ctx["roster_n"], ctx["threshold"]
    need(n == 5 and (3*n+4)//5 <= m <= n, "roster-threshold")
    need(m <= len(indices) <= n and len(indices) == len(sigs), "signature-count")
    need(indices == sorted(set(indices)) and all(i < n for i in indices), "signer-index")
    need(all(len(x) == 64 for x in sigs), "signature-width")
    need(len(set(sigs)) == len(sigs), "duplicate-signature")
    return {"indices": indices, "signature_count": len(sigs), "result": "shape-only-not-signatures"}


DECODERS = {
    "profile": profile, "eligibility": eligibility, "financial_crime": financial_crime,
    "emergency": emergency, "key": check_key, "first": first, "envelope": envelope,
    "emergency_candidate": emergency_candidate, "certificate_body": certificate_body, "proof_shape": proof_shape,
}


def main():
    data = json.loads(Path(__file__).with_name("vectors.json").read_text())
    seen = set()
    counts = {"decode": 0, "refuse": 0}
    sizes = {}
    for v in data["vectors"]:
        assert v["name"] not in seen, v["name"]
        seen.add(v["name"])
        ctx = {**data["fixture_context"], **v.get("context", {})}
        raw = bytes.fromhex(v["hex"])
        assert raw.hex() == v["hex"], v["name"]
        try:
            got = DECODERS[v["kind"]](raw, ctx)
        except ValueError as e:
            got = {"refuse": str(e)}
        assert got == v["expected"], (v["name"], v["expected"], got)
        counts["refuse" if "refuse" in got else "decode"] += 1
        if "refuse" not in got:
            sizes[v["kind"]] = max(sizes.get(v["kind"], 0), len(raw))
    print(f"PASS: {len(seen)} literal vectors; {counts['decode']} decode/predicate specimens, "
          f"{counts['refuse']} expected refusals; no native state or cryptographic authentication")
    print("Maximum accepted specimen bytes by kind:", json.dumps(sizes, sort_keys=True))


if __name__ == "__main__":
    main()
