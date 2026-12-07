#!/usr/bin/env python3
"""S2 revision 3: retained S2 relation plus executable defensive cases (C-2).

Revision 3 copies the retained checker qualification/tools/sec05/
sp2_17_slice2_check.py (SHA-256 bdf2400f...cf1b, unchanged) and adds the
SP2-17 hostile adequacy review S2 cases (review L115-117): hostile proofs at
the ingress certificate and PRIVILEGED_ACCOUNT_PROOF, and at the canonical
envelope import (O3) and ACK import (O8), the owner entry 242 epoch-start
refusal included. Every r3 input is refused in the healthy relation by a real
guard, so healthy graphs keep the retained state sets; each r3 fault switch
removes one guard and must be detected. Analysis only.

Finite S2 role-installation relation, owner authorization 2026-10-30.

Analysis only: no product, network, MultiversX binary or third-party package.
SPEC.json fixes source requirements, bounds, properties and mutant expectations
before this code. Integers/tuples are analysis categories, never G3 encodings,
protocol fields, retry authority, fees or production parameters.

The protected-state graph quotients transport multiplicity and restart stutters.
A separate concrete two-copy graph checks its projection. Both use two distinct
effects. A global shard permutation renames both effects' legs/ACK bits together.
No concrete semantic retry producer is supplied: continuation is an explicitly
assumed admitted-eligibility input. Native G3/AR-13 admission remains OPEN.
"""
import argparse
from collections import Counter, deque
import gzip
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import NamedTuple


# Availability predicates, not native fields or allocations.
EVIDENCE, DEPENDENCY, AUTHORITY, FUNDING, CONTINUATION = 1, 2, 4, 8, 16
ALL = 31


class Leg(NamedTuple):
    role: int
    applied: int = 0
    applications: int = 0
    owner: int = 0             # 0 baseline; 1 this leg; 2 independent other leg
    final: int = 0
    ack: int = 0
    bit: int = 0               # 0 absent; 1 consuming block provisional; 2 stable
    bit_auth: int = 0
    env: int = 0
    cycle: int = 0             # bounded foreign B then A control


class Effect(NamedTuple):
    origin: int = 0            # 0 absent; 1 origin provisional; 2 canonical
    opened: int = 0
    origin_count: int = 0
    closed: int = 0            # 0 pending; 1 consuming block provisional; 2 stable
    closes: int = 0
    discarded: int = 0         # analysis remembers replaced noncanonical identity
    legs: tuple = ()


class State(NamedTuple):
    effects: tuple
    replaced: int = 0
    lost: int = 0


class Event(NamedTuple):
    kind: str
    effect: int = -1
    leg: int = -1
    variant: str = ""
    locus: str = ""           # analysis input locus, not a protocol field
    source_domains: tuple = ()  # five distinct decoded source fields; no native encoding


class Decision(NamedTuple):
    state: State
    accepted: bool = False
    emitted_ack: bool = False
    mutated_role: bool = False


# ---------------------------------------------------------------------------
# r3 defensive layer (SP2-17 hostile adequacy review, 7 Dec 2026, C-1/C-2).
# Basis: review L52-72; Part A L1189, L5388, L437, L6881, L10471, L10486;
# Security Spec L303, P01 L305; owner entries 171, 177(a/b), 178, 242.
# Abstract only: no signature scheme, roster, threshold value, codec or native
# proof is selected. Member ids, set sizes and threshold rules below are finite
# enumeration indices, not protocol values. This block is identical in every
# r3 checker of slices S1-S7.
# ---------------------------------------------------------------------------
R3_NMAX = 4                 # bound on the abstract full authority-set size
R3_UNBOUND_VARIANTS = (0, 1)  # 0: canonical copy; 1: one unauthenticated field varied

R3_KEY_FAULT = 'r3_key_includes_unbound'
R3_PROOF_FAULTS = {
    # fault switch                    -> hostile proof case it wrongly admits
    'r3_accept_below_threshold': 'too_few_signers',
    'r3_count_duplicate_signers': 'duplicate_signer',
    'r3_count_nonmember_signers': 'non_member_signer',
    'r3_skip_aggregate_check': 'full_bitmap_aggregate_mismatch',
    'r3_threshold_from_available': 'threshold_from_available_members',
    'r3_accept_epoch_start_proof': 'epoch_start_metachain_proof',
}
R3_PROOF_CASES = tuple(R3_PROOF_FAULTS.values())
R3_PROOF_CONTROLS = ('valid_full_set', 'valid_at_threshold')


class R3Cert(NamedTuple):
    n: int              # full authority-set size (members are 0..n-1)
    rule: tuple         # rule[k-1] = threshold for a set of size k
    bitmap: tuple       # claimed participants, as presented (may repeat)
    aggregate: frozenset  # participants the aggregate signature actually covers
    available: frozenset  # members currently available (never the denominator)
    epoch_start: bool   # an epoch-start metachain proof


def r3_rules(nmax=R3_NMAX):
    """Every threshold rule r with 1 <= r(k) <= k for k = 1..nmax (24 rules
    for nmax 4). No rule is selected: every property holds for each one."""
    rules = [()]
    for k in range(1, nmax+1):
        rules = [r+(t,) for r in rules for t in range(1, k+1)]
    return rules


def r3_admit(cert, fault=''):
    """Expected proof admission (OD-177(b), OD-242, Part A L1189). Each guard
    is a separate check so that one fault switch removes exactly one guard."""
    members = frozenset(range(cert.n))
    if cert.epoch_start and fault != 'r3_accept_epoch_start_proof':
        return False
    if len(set(cert.bitmap)) != len(cert.bitmap) and fault != 'r3_count_duplicate_signers':
        return False
    if any(x not in members for x in cert.bitmap) and fault != 'r3_count_nonmember_signers':
        return False
    if frozenset(cert.bitmap) != cert.aggregate and fault != 'r3_skip_aggregate_check':
        return False
    base = len(cert.available) if fault == 'r3_threshold_from_available' else cert.n
    need = cert.rule[base-1]
    if fault == 'r3_accept_below_threshold':
        need -= 1
    return len(cert.bitmap) >= need


def r3_specimens(n, rule):
    """Single-construction specimens for one (set size, rule) point."""
    t, m = rule[n-1], tuple(range(n))
    full = frozenset(m)
    out = {'valid_full_set': R3Cert(n, rule, m, full, full, False),
           'valid_at_threshold': R3Cert(n, rule, m[:t], frozenset(m[:t]), full, False),
           'too_few_signers': R3Cert(n, rule, m[:t-1], frozenset(m[:t-1]), full, False),
           'non_member_signer': R3Cert(n, rule, m[:t-1]+(n,), frozenset(m[:t-1]+(n,)), full, False),
           'full_bitmap_aggregate_mismatch': R3Cert(n, rule, m, frozenset(m[:t-1]), full, False),
           'epoch_start_metachain_proof': R3Cert(n, rule, m, full, full, True)}
    if t >= 2:
        out['duplicate_signer'] = R3Cert(n, rule, m[:t-1]+(m[0],), frozenset(m[:t-1]), full, False)
    for a in range(1, n):
        if rule[a-1] <= a < t:  # available members alone reach their own rule but not the full-set threshold
            out['threshold_from_available_members'] = R3Cert(
                n, rule, m[:a], frozenset(m[:a]), frozenset(m[:a]), False)
            break
    return out


def r3_all_specimens():
    for n in range(1, R3_NMAX+1):
        for rule in r3_rules():
            yield from ((n, rule, case, cert) for case, cert in r3_specimens(n, rule).items())


_R3_CACHE = {}


def r3_proof_accepted(case, fault=''):
    """Graph guard: does ANY in-bound specimen of this hostile case pass the
    admission predicate under this relation? Healthy relation: never."""
    key = (case, fault)
    if key not in _R3_CACHE:
        _R3_CACHE[key] = any(r3_admit(cert, fault) for _, _, c, cert in r3_all_specimens() if c == case)
    return _R3_CACHE[key]


def r3_proof_table(fault=''):
    """Exhaustive decision table over every (n <= R3_NMAX, rule) point.
    Assertion r3_proof_admission_table: controls admitted, every hostile
    specimen refused."""
    table = {}
    for n, rule, case, cert in r3_all_specimens():
        row = table.setdefault(case, {'specimens': 0, 'admitted': 0})
        row['specimens'] += 1
        row['admitted'] += r3_admit(cert, fault)
    bad = [c for c, row in table.items()
           if (c in R3_PROOF_CONTROLS and row['admitted'] != row['specimens'])
           or (c not in R3_PROOF_CONTROLS and row['admitted'])]
    return {'assertion': 'r3_proof_admission_table', 'holds': not bad,
            'failing_cases': sorted(bad), 'table': table, 'bound_nmax': R3_NMAX,
            'rules_per_size': len(r3_rules())}


def r3_key(auth, unbound, fault=''):
    """Consumption/replay key (OD-177(a), Part A L10471): authenticated fields only."""
    return (auth, unbound) if fault == R3_KEY_FAULT else (auth,)


def r3_key_property(auth_domain, fault=''):
    """Assertion r3_key_authenticated_only: items equal in every authenticated
    field share one key, whatever any unauthenticated field holds."""
    split = [a for a in auth_domain if len({r3_key(a, u, fault) for u in R3_UNBOUND_VARIANTS}) != 1]
    return {'assertion': 'r3_key_authenticated_only', 'holds': not split,
            'authenticated_items': len(auth_domain), 'split_items': len(split)}


def r3_replay_refused(auth, consumed_variants, fault=''):
    """Guard on a re-presented item carrying unbound variant 1. The consumed
    key set holds the keys of the copies actually consumed (variant 0)."""
    consumed = {r3_key(auth, v, fault) for v in consumed_variants}
    return r3_key(auth, 1, fault) in consumed


R3_EDGE_ASSERTIONS = {'r3_replay_': 'r3_replay_refused_unchanged',
                      'r3_proof_': 'r3_proof_refused_unchanged'}


def r3_edge_fault(before, event, after):
    """Independent postcondition: a refused hostile r3 input leaves the whole
    protected state equal to its prestate (no second consumption, no admission)."""
    for prefix, name in R3_EDGE_ASSERTIONS.items():
        if event.startswith(prefix) and after != before:
            return name
    return None


def r3_static(auth_domain, fault=''):
    return [r3_key_property(auth_domain, fault), r3_proof_table(fault)]


# --- S2-specific r3 cases --------------------------------------------------
# Review L115-117 (S2): C-2 at ingress (ingress certificate and
# PRIVILEGED_ACCOUNT_PROOF, model L95-96) and the OD-242 epoch-start refusal at
# canonical envelope import (O3, model L67) and ACK import (O8, model L72).
# The ingress loci are programme-authority certificates, not metachain proofs,
# so the epoch-start case is presented only at O3/O8. C-1 is recorded adequate
# for S2 (review L109) and is not added.
R3_INGRESS_LOCI = ("ingress_certificate", "privileged_account_proof")
R3_INGRESS_CASES = tuple(c for c in R3_PROOF_CASES if c != "epoch_start_metachain_proof")
R3_IMPORT_STAGES = ("envelope_import", "ack_import")


def r3_events(state):
    for i, effect in enumerate(state.effects):
        if not effect.origin and not effect.discarded:
            for locus in R3_INGRESS_LOCI:
                for case in R3_INGRESS_CASES:
                    yield Event("r3_proof", i, -1, case, locus)
        if not effect.origin:
            continue
        for j, leg in enumerate(effect.legs):
            if not leg.applied:
                for case in R3_PROOF_CASES:
                    yield Event("r3_proof", i, j, case, "envelope_import")
            if leg.applied and not leg.final and effect.opened and not effect.closed:
                for case in R3_PROOF_CASES:
                    yield Event("r3_proof", i, j, case, "ack_import")


def r3_step(state, event, action, concrete, mutant):
    """A hostile proof is acted on only if the admission predicate accepts it."""
    i, j, case, locus = event.effect, event.leg, event.variant, event.locus
    fault, scope = r3_scoped(mutant)
    if scope and scope != locus:
        fault = ""  # locus-scoped switch: the guard is removed at one locus only
    if not r3_proof_accepted(case, fault):
        return Decision(state)
    effect = state.effects[i]
    if locus in R3_INGRESS_LOCI:
        legs = tuple(leg._replace(env=1 if concrete else 0) for leg in effect.legs)
        return Decision(put_effect(state, i, effect._replace(
            origin=1, origin_count=effect.origin_count+1, opened=1, legs=legs)), True)
    leg = effect.legs[j]
    if locus == "envelope_import":
        return Decision(put_leg(state, i, j, leg._replace(
            role=expected_role(action), applied=1, owner=1, applications=leg.applications+1,
            final=0, ack=1 if concrete else 0)), True, True, True)
    return Decision(put_leg(state, i, j, leg._replace(bit=1, bit_auth=1)), True)


def r3_scoped(mutant):
    fault, _, scope = mutant.partition("@")
    return fault, scope


def r3_scoped_faults():
    """Every (fault switch, locus) pair at which that switch's case is presented."""
    out = []
    for fault, case in R3_PROOF_FAULTS.items():
        loci = (R3_INGRESS_LOCI if case in R3_INGRESS_CASES else ()) + R3_IMPORT_STAGES
        out += [fault + "@" + locus for locus in loci]
    return out


def r3_s2_edge_fault(before, event, after):
    if event.kind != "r3_proof":
        return None
    return r3_edge_fault(before, f"r3_proof_{event.variant}_{event.locus}", after)


def r3_required_inputs(spec, legs):
    required = set()
    for i in range(spec["bounds"]["effects"]):
        for locus in R3_INGRESS_LOCI:
            required |= {input_key(Event("r3_proof", i, -1, c, locus)) for c in R3_INGRESS_CASES}
        for j in range(legs):
            for stage in R3_IMPORT_STAGES:
                required |= {input_key(Event("r3_proof", i, j, c, stage)) for c in R3_PROOF_CASES}
    return required


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key: " + key)
        result[key] = value
    return result


def read_json(path):
    return json.loads(Path(path).read_text(), object_pairs_hook=unique)


def checked_path(path):
    p = Path(path).absolute()
    if p != p.resolve(strict=True):
        raise ValueError("symlink or noncanonical input path: " + str(p))
    return p


def scoped_caps(spec, legs):
    caps = spec["operational_caps"]
    if (set(caps) != {"max_seconds", "max_states"}
            or type(caps["max_seconds"]) is not int
            or type(caps["max_states"]) is not int
            or caps["max_states"] != 250000
            or caps["max_seconds"] not in (120, 900)
            or (caps["max_seconds"] == 900 and (type(legs) is not int or legs != 3))):
        raise ValueError("host caps differ from owner scope; 900 seconds requires legs=3")
    return caps


def load(manifest_path, legs=None):
    p = checked_path(manifest_path)
    manifest = read_json(p)
    if manifest["checker_sha256"] != sha(__file__):
        raise ValueError("checker identity differs")
    for item in manifest["inputs"]:
        q = checked_path(item["path"])
        if sha(q) != item["sha256"]:
            raise ValueError("input identity differs: " + str(q))
    spec = read_json(checked_path(manifest["spec_path"]))
    if spec["bounds"] != {"effects": 2, "target_legs_max": 3,
                          "message_copies_max": 2, "restarts_per_boundary": 1,
                          "block_replacements": 1}:
        raise ValueError("bounds differ from owner scope")
    scoped_caps(spec, legs)
    if tuple(spec["hostile_apply_variants"]) != APPLY_HOSTILES or tuple(spec["hostile_ack_variants"]) != ACK_HOSTILES:
        raise ValueError("hostile input inventory differs from source-bound SPEC")
    return manifest, spec


def baseline(action):
    return 0 if action == "grant" else 1


def expected_role(action):
    return 1 - baseline(action)


def empty_effect(legs, action, discarded=0):
    return Effect(discarded=discarded,
                  legs=tuple(Leg(baseline(action)) for _ in range(legs)))


def initial(legs, action):
    return State(tuple(empty_effect(legs, action) for _ in range(2)))


def put_effect(state, index, effect):
    values = list(state.effects)
    values[index] = effect
    return state._replace(effects=tuple(values))


def put_leg(state, i, j, leg):
    effect = state.effects[i]
    values = list(effect.legs)
    values[j] = leg
    return put_effect(state, i, effect._replace(legs=tuple(values)))


def allowed(mask, required):
    return mask & required == required


def domain_bad(variant):
    return variant in ("wrong_domain", "zero_domain", "missing_domain")


APPLY_HOSTILES = ("wrong_origin", "wrong_domain", "zero_domain", "missing_domain",
                  "wrong_payload", "wrong_ceb", "wrong_account", "wrong_shard",
                  "wrong_predecessor", "wrong_result", "underfunded")
SOURCE_DOMAIN_LOCI = ("ingress_certificate", "privileged_account_proof", "adminop_identity",
                      "admin_context", "open_effect_commitment")


def apply(state, event, action, concrete, mutant, mask):
    """Decoded-predicate relation. Rejections return the actual unchanged state.

    Hostile inputs are evaluated by these guards, not preassigned no-op events.
    Signature/proof construction and native rollback are nevertheless abstract.
    """
    i, j, variant = event.effect, event.leg, event.variant
    effect, leg = state.effects[i], state.effects[i].legs[j]
    required = EVIDENCE | DEPENDENCY | (0 if mutant == "destination_funding" else FUNDING)
    if not allowed(mask, required):
        return Decision(state)
    if (mutant == "J_effect1_wedged_by_effect0" and i == 1 and
            not role_prerequisites_available(state._replace(effects=(state.effects[0],)), action)):
        return Decision(state)
    if (effect.origin != 2 and mutant != "origin_canonical") or (variant == "wrong_origin" and mutant != "origin_context"):
        return Decision(state)
    if domain_bad(variant) and mutant != "domain_dedup":
        return Decision(state)
    if variant in ("wrong_payload", "wrong_ceb", "wrong_account", "wrong_shard",
                   "wrong_predecessor", "wrong_result") and mutant != "inner_binding":
        return Decision(state)
    if concrete and not leg.env:
        return Decision(state)
    result = expected_role(action)
    duplicate = leg.applied and mutant != "leg_dedup"
    if mutant == "foreign_equal" and leg.role == result:
        duplicate = True
    if duplicate:
        if leg.role != result and mutant != "H_dup_apply_any_role":
            return Decision(state)
        if mutant == "restored_redrive":
            return Decision(state)
        # Same-leg identity is checked before this re-emission path.
        ack = min(2, leg.ack + 1) if concrete else int(leg.final and not leg.bit)
        nxt = leg._replace(ack=ack, env=leg.env-1 if concrete else 0)
        return Decision(put_leg(state, i, j, nxt), True, True)
    if leg.role != baseline(action) and mutant != "predecessor":
        return Decision(state)
    role = baseline(action) if mutant == "result" else result
    applied = 0 if mutant == "apply_atomicity" else 1
    nxt = leg._replace(role=role, applied=applied, owner=1,
                       applications=leg.applications+1, final=0,
                       ack=1 if concrete else 0, env=leg.env-1 if concrete else 0)
    return Decision(put_leg(state, i, j, nxt), True, True, True)


G3_FIELDS = ("family", "instance", "phase", "subject", "target", "dependency", "required_set")
ACK_HOSTILES = (("wrong_domain", "zero_domain", "missing_domain", "wrong_commitment",
                 "wrong_ack_origin") + tuple("wrong_"+x for x in G3_FIELDS) + ("underfunded",))


def consume_ack(state, event, concrete, mutant, mask):
    i, j, variant = event.effect, event.leg, event.variant
    effect, leg = state.effects[i], state.effects[i].legs[j]
    if not allowed(mask, EVIDENCE | (0 if mutant == "ack_funding" else FUNDING)):
        return Decision(state)
    if (not effect.opened or effect.closed) and mutant != "live_effect":
        return Decision(state)
    if not leg.applied:
        return Decision(state)
    if not leg.final and mutant != "ack_canonical":
        return Decision(state)
    if concrete and not leg.ack:
        return Decision(state)
    if not concrete and not (leg.ack or leg.bit or not leg.final):
        return Decision(state)
    if domain_bad(variant):
        return Decision(state)
    if variant == "wrong_commitment" and mutant != "commitment":
        return Decision(state)
    if variant == "wrong_ack_origin":
        return Decision(state)
    for field in G3_FIELDS:
        if variant == "wrong_"+field and mutant != "g3_"+field:
            return Decision(state)
    # Exact duplicates authenticate before idempotent progress handling.
    if leg.bit:
        nxt = leg._replace(ack=leg.ack-1 if concrete else 0)
        return Decision(put_leg(state, i, j, nxt), True)
    target = (j+1) % len(effect.legs) if mutant == "ack_target" else j
    nxt = state
    if concrete:
        nxt = put_leg(nxt, i, j, leg._replace(ack=leg.ack-1))
    target_leg = nxt.effects[i].legs[target]
    nxt = put_leg(nxt, i, target, target_leg._replace(
        bit=1, bit_auth=0 if mutant == "ack_atomicity" else 1,
        ack=target_leg.ack if concrete else 0))
    return Decision(nxt, True)


def step(state, event, action, concrete=False, mutant="healthy", mask=ALL):
    kind, i, j, variant = event.kind, event.effect, event.leg, event.variant
    if kind == "r3_proof":
        return r3_step(state, event, action, concrete, mutant)
    if variant == "underfunded":
        mask &= ~FUNDING
    if variant == "authority_absent":
        mask &= ~AUTHORITY
    if kind == "apply":
        return apply(state, event, action, concrete, mutant, mask)
    if kind == "ack":
        return consume_ack(state, event, concrete, mutant, mask)
    if kind == "admit":
        effect = state.effects[i]
        required = ALL
        if mutant == "source_funding":
            required &= ~FUNDING
        if mutant == "ingress_authority":
            required &= ~AUTHORITY
        if ((effect.origin or effect.discarded) and mutant != "P_duplicate_admit") or not allowed(mask, required):
            return Decision(state)
        if variant not in ("", "underfunded", "authority_absent", "wrong_domain", "zero_domain", "missing_domain"):
            return Decision(state)
        # Distinct decoded inputs and validation paths, not five labels on a guard.
        domains = dict(zip(SOURCE_DOMAIN_LOCI, event.source_domains or ("valid",)*5))
        if len(domains) != 5:
            return Decision(state)
        if domain_bad(variant) and not event.source_domains:
            return Decision(state)
        if domains["ingress_certificate"] != "valid" and mutant != "I_admit_ignores_domain":
            return Decision(state)
        if domains["privileged_account_proof"] != "valid" and mutant != "I_admit_ignores_domain":
            return Decision(state)
        if domains["adminop_identity"] != "valid" and mutant != "I_admit_ignores_domain":
            return Decision(state)
        if domains["admin_context"] != "valid" and mutant != "I_admit_ignores_domain":
            return Decision(state)
        if domains["open_effect_commitment"] != "valid" and mutant != "I_admit_ignores_domain":
            return Decision(state)
        legs = tuple(leg._replace(env=1 if concrete else 0) for leg in effect.legs)
        new = effect._replace(origin=1, origin_count=1,
                              opened=0 if mutant == "origin_open" else 1, legs=legs)
        return Decision(put_effect(state, i, new), True)
    if kind == "origin_final":
        effect = state.effects[i]
        if effect.origin == 1 and allowed(mask, EVIDENCE):
            return Decision(put_effect(state, i, effect._replace(origin=2)), True)
        return Decision(state)
    if kind == "local_final":
        leg = state.effects[i].legs[j]
        if not leg.applied or leg.final or not allowed(mask, EVIDENCE):
            return Decision(state)
        if concrete:
            # Concrete queue occupancy fixes which quotient finalization event exists.
            if bool(leg.ack) != (variant == "present"):
                return Decision(state)
            return Decision(put_leg(state, i, j, leg._replace(final=1)), True)
        if variant == "absent":
            if state.lost:
                return Decision(state)
            return Decision(put_leg(state, i, j, leg._replace(final=1, ack=0))._replace(lost=1), True)
        return Decision(put_leg(state, i, j, leg._replace(final=1, ack=1)), True)
    if kind == "reemit":
        effect, leg = state.effects[i], state.effects[i].legs[j]
        required = EVIDENCE | DEPENDENCY | CONTINUATION | (0 if mutant == "continuation_funding" else FUNDING)
        if not allowed(mask, required):
            return Decision(state)
        if not leg.applied or leg.role != expected_role(action) or mutant == "restored_redrive":
            return Decision(state)
        ack = min(2, leg.ack+1) if concrete else int(leg.final and not leg.bit)
        if mutant == "redrive_loses_ack" and leg.final and leg.ack and not leg.bit:
            ack = 0
        return Decision(put_leg(state, i, j, leg._replace(ack=ack)), True, True)
    if kind == "redeliver_env":
        effect, leg = state.effects[i], state.effects[i].legs[j]
        if not concrete or effect.origin != 2 or effect.closed or not allowed(mask, CONTINUATION | FUNDING):
            return Decision(state)
        return Decision(put_leg(state, i, j, leg._replace(env=min(2, leg.env+1))), True)
    if kind == "lose_ack":
        leg = state.effects[i].legs[j]
        if state.lost or not leg.ack or not leg.final or leg.bit:
            return Decision(state)
        if concrete and ((leg.ack > 1) != (variant == "copy_remaining")):
            return Decision(state)
        ack = leg.ack-1 if concrete else int(variant == "copy_remaining")
        new = put_leg(state, i, j, leg._replace(ack=ack))
        return Decision(new._replace(lost=1), True)
    if kind == "close":
        effect = state.effects[i]
        if not effect.opened or effect.closed or not allowed(mask, EVIDENCE | FUNDING):
            return Decision(state)
        ready = any(leg.bit for leg in effect.legs) if mutant == "full_ack_set" else all(leg.bit for leg in effect.legs)
        if not ready:
            return Decision(state)
        return Decision(put_effect(state, i, effect._replace(opened=0, closed=1, closes=effect.closes+1)), True)
    if kind == "finalize_source":
        if not allowed(mask, EVIDENCE):
            return Decision(state)
        effects = []
        for effect in state.effects:
            legs = tuple(leg._replace(bit=2) if leg.bit == 1 else leg for leg in effect.legs)
            effects.append(effect._replace(legs=legs, closed=2 if effect.closed == 1 else effect.closed))
        return Decision(state._replace(effects=tuple(effects)), True)
    if kind == "foreign_b":
        leg = state.effects[i].legs[j]
        if leg.cycle:
            return Decision(state)
        changed = leg._replace(role=expected_role(action), owner=2, cycle=1)
        if mutant == "U_foreign_application":
            changed = changed._replace(applied=1, applications=max(1, leg.applications))
        return Decision(put_leg(state, i, j, changed), True)
    if kind == "foreign_a":
        leg = state.effects[i].legs[j]
        if leg.cycle != 1:
            return Decision(state)
        return Decision(put_leg(state, i, j, leg._replace(role=baseline(action), owner=2, cycle=2)), True)
    if kind == "restart":
        if mutant == "restart_identity" and variant == "destination_after":
            for n, effect in enumerate(state.effects):
                for k, leg in enumerate(effect.legs):
                    if leg.applied:
                        return Decision(put_leg(state, n, k, leg._replace(applied=0)), True)
        # Whole durable state retained; at most one event per named boundary in controls.
        return Decision(state, True)
    if kind == "replace_source":
        if state.replaced:
            return Decision(state)
        effects = list(state.effects)
        shared = all(e.origin == 1 or e.closed == 1 or any(l.bit == 1 for l in e.legs)
                     for e in effects)
        for n, effect in enumerate(effects):
            if mutant == "shared_rollback" and shared and n == 1:
                continue
            if effect.origin == 1:
                effects[n] = empty_effect(len(effect.legs), action, discarded=1)
            else:
                legs = []
                for leg in effect.legs:
                    if leg.bit == 1:
                        leg = leg._replace(bit=0, bit_auth=0,
                                           ack=min(2, leg.ack+1) if concrete else 1)
                    legs.append(leg)
                effects[n] = effect._replace(legs=tuple(legs),
                    opened=1 if effect.closed == 1 else effect.opened,
                    closed=0 if effect.closed == 1 else effect.closed,
                    closes=0 if effect.closed == 1 else effect.closes)
        return Decision(state._replace(effects=tuple(effects), replaced=1), True)
    if kind == "replace_destination":
        if state.replaced:
            return Decision(state)
        nxt = state
        shared = all(e.legs[j].applied and not e.legs[j].final for e in state.effects)
        for n, effect in enumerate(state.effects):
            leg = effect.legs[j]
            if leg.applied and not leg.final and not (mutant == "shared_rollback" and shared and n == 1):
                new = Leg(baseline(action), env=min(2, leg.env+1) if concrete else 0)
                nxt = put_leg(nxt, n, j, new)
        return Decision(nxt._replace(replaced=1), True)
    raise ValueError("unknown event: " + str(event))


def state_fault(state, action):
    for effect in state.effects:
        if effect.origin_count > 1 or effect.origin and not (effect.opened or effect.closed):
            return "origin_obligation"
        if effect.closed and not all(leg.bit for leg in effect.legs):
            return "full_ack_set"
        if effect.closes > 1 or bool(effect.opened) != bool(effect.origin and not effect.closed):
            return "origin_obligation"
        for leg in effect.legs:
            if leg.applications > 1:
                return "destination_once"
            if leg.owner == 1 and not leg.applied:
                return "role_identity_atomicity"
            if bool(leg.applications) != bool(leg.applied):
                return "durable_leg_identity"
            if leg.owner == 1 and leg.role != expected_role(action):
                return "exact_result"
            if leg.applied and effect.origin != 2:
                return "protected_origin"
            if leg.bit and not leg.applied:
                return "ack_application"
            if leg.bit and not leg.final:
                return "ack_canonical"
            if leg.bit and not leg.bit_auth:
                return "ack_record_atomicity"
            if not 0 <= leg.env <= 2 or not 0 <= leg.ack <= 2:
                return "message_copy_bound"
    return None


def legitimate_step(event):
    return event.kind not in {"admit", "restart", "replace_source", "replace_destination",
                              "foreign_a", "foreign_b", "lose_ack"}


def edge_fault(before, event, decision, action, concrete):
    """Independent source-derived acceptance/atomic-boundary postconditions."""
    after = decision.state
    kind, i, j, variant = event.kind, event.effect, event.leg, event.variant
    if not decision.accepted:
        return "rejection_atomicity" if after != before else None
    if kind == "close" and (not before.effects[i].opened or before.effects[i].closed):
        return "close_live_effect"
    if kind == "admit":
        if before.effects[i].origin or before.effects[i].discarded:
            return "admission_once"
        if variant in ("wrong_domain", "zero_domain", "missing_domain") or any(x != "valid" for x in event.source_domains):
            return "domain_isolation"
    if kind in ("foreign_a", "foreign_b"):
        old, new = before.effects[i].legs[j], after.effects[i].legs[j]
        if ((old.applied, old.applications, old.final, old.ack, old.bit, old.bit_auth) !=
                (new.applied, new.applications, new.final, new.ack, new.bit, new.bit_auth)):
            return "foreign_actor_identity"
    # Every emission route, including duplicate apply, obeys exact result binding.
    if kind in ("apply", "reemit") and decision.emitted_ack:
        old = before.effects[i].legs[j]
        if not old.applied and not decision.mutated_role:
            return "ack_application"
        if kind == "apply" and decision.mutated_role and old.applied:
            return "destination_once"
        if old.applied and old.role != expected_role(action):
            return "ack_result_binding"
    if decision.accepted and variant == "underfunded":
        return {"admit": "funded_admission", "apply": "funded_destination",
                "ack": "funded_ack", "reemit": "funded_continuation",
                "close": "funded_close"}[kind]
    if decision.accepted and kind == "admit" and variant == "authority_absent":
        return "ingress_authority"
    if kind == "apply" and decision.accepted:
        old = before.effects[i].legs[j]
        if variant == "wrong_origin":
            return "protected_origin"
        if variant in ("wrong_payload", "wrong_ceb", "wrong_account", "wrong_shard",
                       "wrong_predecessor", "wrong_result"):
            return "exact_inner_binding"
        if domain_bad(variant):
            return "domain_isolation"
        if decision.mutated_role and not old.applied and old.role != baseline(action):
            return "exact_predecessor"
        if decision.emitted_ack and not old.applied and not decision.mutated_role:
            return "ack_application"
    if kind == "ack" and decision.accepted:
        effect, leg = before.effects[i], before.effects[i].legs[j]
        if not effect.opened or effect.closed:
            return "ack_live_effect"
        if not leg.final:
            return "ack_canonical"
        if domain_bad(variant):
            return "domain_isolation"
        if variant == "wrong_ack_origin":
            return "ack_origin"
        if variant == "wrong_commitment":
            return "ack_effect_binding"
        if variant.startswith("wrong_") and variant[6:] in G3_FIELDS:
            return "ack_tuple"
        for k, (old, new) in enumerate(zip(effect.legs, after.effects[i].legs)):
            if old.bit != new.bit and k != j:
                return "ack_target_binding"
    if kind == "restart":
        if before != after:
            return "durable_leg_identity"
    if kind == "replace_source" and decision.accepted:
        for old, new in zip(before.effects, after.effects):
            if old.origin == 1:
                if (new.origin or new.opened or new.closed or new.origin_count or
                        any(x.applied or x.bit or x.ack for x in new.legs) or not new.discarded):
                    return "shared_block_rollback"
            else:
                if old.closed == 1 and (new.closed or new.closes or not new.opened):
                    return "shared_block_rollback"
                for a, b in zip(old.legs, new.legs):
                    if a.bit == 1 and (b.bit or b.bit_auth or not b.ack):
                        return "shared_block_rollback"
                    if (a.role, a.applied, a.applications, a.final) != (b.role, b.applied, b.applications, b.final):
                        return "shared_block_rollback"
    if kind == "replace_destination" and decision.accepted:
        for old, new in zip(before.effects, after.effects):
            a, b = old.legs[j], new.legs[j]
            if a.applied and not a.final and (b.applied or b.applications or b.final or
                    b.bit or b.ack or b.role != baseline(action) or b.owner):
                return "shared_block_rollback"
    if after == before:
        return None  # Edge acceptance assertions above still run on stutters.
    fault = state_fault(after, action)
    if not fault and legitimate_step(event) and rank(after) > rank(before):
        return "progress_rank"
    return fault


def source_event(effect, variant, locus):
    domains = tuple(variant if name == locus and domain_bad(variant) else "valid"
                    for name in SOURCE_DOMAIN_LOCI)
    return Event("admit", effect, variant=variant, locus=locus, source_domains=domains)


def events(state, legs, mutant, concrete, boundaries, action, foreign_leg):
    """One input alphabet for healthy and mutated relations (SL2-1).

    The mutant name never selects hostile reachability. All decoded requests
    are attempted against every retained state; guards decide acceptance.
    """
    for i, effect in enumerate(state.effects):
        for locus in SOURCE_DOMAIN_LOCI:
            yield source_event(i, "", locus)
            for variant in ("wrong_domain", "zero_domain", "missing_domain"):
                yield source_event(i, variant, locus)
        yield Event("admit", i, variant="underfunded")
        yield Event("admit", i, variant="authority_absent")
        # Includes absent, pending, already-closed and stable-closed effects.
        yield Event("close", i)
        yield Event("close", i, variant="underfunded")
        if effect.origin == 1:
            yield Event("origin_final", i)
        for j, leg in enumerate(effect.legs):
            yield Event("apply", i, j, locus="destination_replay")
            for variant in APPLY_HOSTILES:
                yield Event("apply", i, j, variant, "destination_replay")
            # Includes ACK before application/finality and late/duplicate ACKs.
            yield Event("ack", i, j, locus="ack_consumption")
            for variant in ACK_HOSTILES:
                yield Event("ack", i, j, variant, "ack_consumption")
            # Must attempt after a foreign role change, not prefilter it away.
            yield Event("reemit", i, j)
            yield Event("reemit", i, j, "underfunded")
            if effect.origin != 2:
                continue
            if leg.applied and not leg.final:
                yield Event("local_final", i, j, "present")
                if not concrete and not state.lost:
                    yield Event("local_final", i, j, "absent")
            if leg.final and leg.ack and not leg.bit and not state.lost:
                if not concrete or leg.ack == 1:
                    yield Event("lose_ack", i, j)
                if not concrete or leg.ack > 1:
                    yield Event("lose_ack", i, j, "copy_remaining")
            if concrete and not effect.closed:
                yield Event("redeliver_env", i, j)
            if (i, j) == foreign_leg:
                if not leg.cycle:
                    yield Event("foreign_b", i, j)
                elif leg.cycle == 1:
                    yield Event("foreign_a", i, j)
    if any(e.closed == 1 or any(x.bit == 1 for x in e.legs) for e in state.effects):
        yield Event("finalize_source")
    if not state.replaced:
        if any(e.origin == 1 or e.closed == 1 or any(x.bit == 1 for x in e.legs) for e in state.effects):
            yield Event("replace_source")
        for j in range(legs):
            if any(e.legs[j].applied and not e.legs[j].final for e in state.effects):
                yield Event("replace_destination", leg=j)
    for boundary in boundaries:
        if boundary_enabled(state, boundary):
            yield Event("restart", variant=boundary)
    yield from r3_events(state)


def boundary_enabled(state, boundary):
    if boundary == "origin_before":
        return any(not e.origin and not e.discarded for e in state.effects)
    if boundary == "origin_after":
        return any(e.origin == 1 for e in state.effects)
    if boundary == "destination_before":
        return any(e.origin == 2 and any(not l.applied for l in e.legs) for e in state.effects)
    if boundary == "destination_after":
        return any(l.applied and not l.final for e in state.effects for l in e.legs)
    if boundary == "ack_before":
        return any(l.final and l.ack and not l.bit for e in state.effects for l in e.legs)
    if boundary == "ack_after":
        return any(l.bit == 1 for e in state.effects for l in e.legs)
    if boundary == "close_before":
        return any(e.opened and all(l.bit for l in e.legs) for e in state.effects)
    if boundary == "close_after":
        return any(e.closed == 1 for e in state.effects)
    raise ValueError("unknown restart boundary")


def rank(state):
    total = 0
    for effect in state.effects:
        if not effect.origin:
            continue
        if effect.closed:
            total += effect.closed == 1
            continue
        total += 2
        total += 2 if effect.origin == 1 else 0
        for leg in effect.legs:
            if not leg.applied:
                total += 6
            elif not leg.final:
                total += 4
            elif not leg.bit:
                total += 2 + (not leg.ack)
    return total


def role_prerequisites_available(state, action):
    """The source-required exact predecessor/result, not a new retry rule.

    A foreign state may make an immutable leg ineligible. An already-produced
    canonical ACK remains consumable; re-emission needs the matching current
    result. Record those blocked states without inventing eventual progress.
    """
    for effect in state.effects:
        if not effect.opened or effect.origin != 2:
            continue
        for leg in effect.legs:
            if not leg.applied and leg.role != baseline(action):
                return False
            if leg.applied and leg.final and not leg.bit and not leg.ack and leg.role != expected_role(action):
                return False
    return True


def leg_rank(leg):
    if not leg.applied:
        return 6
    if not leg.final:
        return 4
    return 2 + (not leg.ack) if not leg.bit else 0


def leg_eligible(leg, action):
    if not leg.applied:
        return leg.role == baseline(action)
    return not (leg.final and not leg.bit and not leg.ack and leg.role != expected_role(action))


def progress_obligations(state, action):
    obligations = []
    for i, effect in enumerate(state.effects):
        if effect.origin == 1:
            obligations.append(("origin", i, -1))
        if effect.closed == 1:
            obligations.append(("final_close", i, -1))
        if effect.origin != 2 or not effect.opened:
            continue
        if all(leg.bit for leg in effect.legs):
            obligations.append(("close", i, -1))
        for j, leg in enumerate(effect.legs):
            if leg_rank(leg) and leg_eligible(leg, action):
                obligations.append(("leg", i, j))
    return obligations


def obligation_rank(state, obligation):
    kind, i, j = obligation
    effect = state.effects[i]
    if kind == "leg":
        return leg_rank(effect.legs[j])
    if kind == "origin":
        return int(effect.origin == 1)
    if kind == "close":
        return int(not effect.closed)
    return int(effect.closed == 1)


def progress_obstruction(state, successors, action):
    for obligation in progress_obligations(state, action):
        old = obligation_rank(state, obligation)
        if not any(legitimate_step(e) and obligation_rank(d.state, obligation) < old
                   for e, d in successors):
            return obligation
    return None


def canonical(state, legs, foreign_leg):
    # One GLOBAL shard permutation for both effects, including bits/role states.
    options = []
    for perm in itertools.permutations(range(legs)):
        if perm[foreign_leg[1]] != foreign_leg[1]:
            continue  # Selected physical target remains selected through canonicalization.
        effects = tuple(e._replace(legs=tuple(e.legs[j] for j in perm)) for e in state.effects)
        options.append(state._replace(effects=effects))
    return min(options)


def project(state):
    effects = []
    for effect in state.effects:
        legs = tuple(l._replace(env=0, ack=int(l.final and not l.bit and bool(l.ack))) for l in effect.legs)
        effects.append(effect._replace(legs=legs))
    return state._replace(effects=tuple(effects))


def describe(state):
    return {"effects": [dict(e._asdict(), legs=[l._asdict() for l in e.legs]) for e in state.effects],
            "replaced": state.replaced, "lost": state.lost}


def decode(value):
    effects = []
    for e in value["effects"]:
        e = dict(e)
        e["legs"] = tuple(Leg(**x) for x in e["legs"])
        effects.append(Effect(**e))
    return State(tuple(effects), value["replaced"], value["lost"])


def controls(spec, action, foreign_leg):
    """Executed source-bound input and boundary controls, not native KATs."""
    results = []

    def do(state, event, expected=True, mask=ALL):
        result = step(state, event, action, mask=mask)
        if result.accepted != expected or edge_fault(state, event, result, action, False):
            raise ValueError("control decision/property differs: " + str(event))
        if not expected and result.state != state:
            raise ValueError("rejected control changed protected projection")
        return result.state

    start = initial(3, action)
    opened = do(start, Event("admit", 0))
    origin = do(opened, Event("origin_final", 0))
    applied = do(origin, Event("apply", 0, 0))
    final = do(applied, Event("local_final", 0, 0, "present"))
    bit = do(final, Event("ack", 0, 0))
    for locus in spec["domains"]:
        for domain in spec["domain_classes"]:
            variant = "" if domain == "valid" else domain+"_domain"
            if locus == "destination_replay":
                base = applied
                event = Event("apply", 0, 0, variant)
            elif locus == "ack_consumption":
                base = final
                event = Event("ack", 0, 0, variant)
            else:
                # Earlier domain checks are required decoded ingress/admission predicates.
                # They do not model a new CEB installation or a concrete signature codec.
                base = start
                event = source_event(0, variant, locus)
            after = do(base, event, domain == "valid")
            if domain != "valid":
                after = do(after, event._replace(variant="", source_domains=()))
            results.append({"kind": "domain", "locus": locus, "class": domain,
                            "events": [event._asdict()], "valid_after_rejection": domain != "valid",
                            "protected_state": describe(after), "scope": "decoded predicate only; native bytes/crypto UNKNOWN"})
    for variant in ("wrong_origin", "wrong_payload", "wrong_ceb", "wrong_account", "wrong_shard"):
        do(origin, Event("apply", 0, 0, variant), False)
        results.append({"kind": "envelope_field", "variant": variant})
    for base, event in [(start, Event("admit", 0, variant="underfunded")),
                        (start, Event("admit", 0, variant="authority_absent")),
                        (opened, Event("apply", 0, 0)),
                        (origin, Event("apply", 0, 0, "underfunded")),
                        (final, Event("ack", 0, 0, "underfunded")),
                        (final, Event("reemit", 0, 0, "underfunded"))]:
        do(base, event, False)
        results.append({"kind": "source_guard", "event": event._asdict()})
    for variant in ("wrong_commitment", "wrong_ack_origin") + tuple("wrong_"+x for x in G3_FIELDS):
        do(final, Event("ack", 0, 0, variant), False)
        results.append({"kind": "ack_field", "variant": variant})
    # Native grant must not require an already-installed target role.
    if origin.effects[0].legs[0].role != baseline(action) or applied.effects[0].legs[0].role != expected_role(action):
        raise ValueError("independent grant/revoke result differs")
    results.append({"kind": "role_control", "action": action, "baseline": baseline(action),
                    "result": expected_role(action), "applications": applied.effects[0].legs[0].applications})
    # Equal result from a DIFFERENT leg does not authorize a duplicate ACK.
    fi, fj = foreign_leg
    foreign_origin = do(do(start, Event("admit", fi)), Event("origin_final", fi))
    foreign_applied = do(foreign_origin, Event("apply", fi, fj))
    foreign = do(foreign_origin, Event("foreign_b", fi, fj))
    do(foreign, Event("apply", fi, fj), False)
    cycle = do(do(foreign_applied, Event("foreign_b", fi, fj)), Event("foreign_a", fi, fj))
    do(cycle, Event("apply", fi, fj), False)
    results.append({"kind": "foreign_equal_and_cycle", "foreign": describe(foreign), "cycle": describe(cycle)})
    # Independent availability classes exercise each missing conjunction factor.
    availability_ops = [(start, Event("admit", 0), ALL),
                        (opened, Event("origin_final", 0), EVIDENCE),
                        (origin, Event("apply", 0, 0), EVIDENCE | DEPENDENCY | FUNDING),
                        (applied, Event("local_final", 0, 0, "present"), EVIDENCE),
                        (final._replace(lost=1), Event("reemit", 0, 0), EVIDENCE | DEPENDENCY | FUNDING | CONTINUATION),
                        (final, Event("ack", 0, 0), EVIDENCE | FUNDING)]
    for base, event, required in availability_ops:
        for mask in range(32):
            do(base, event, mask & required == required, mask)
            results.append({"kind": "availability", "event": event._asdict(), "mask": mask,
                            "required": required, "accepted": mask & required == required})
    # Finish the exact required set; every proper subset must remain live.
    states = {"origin_before": start, "origin_after": opened,
              "destination_before": origin, "destination_after": applied,
              "ack_before": final, "ack_after": bit}
    full = bit
    for j in (1, 2):
        full = do(full, Event("apply", 0, j))
        full = do(full, Event("local_final", 0, j, "present"))
        full = do(full, Event("ack", 0, j))
    states["close_before"] = full
    closed = do(full, Event("close", 0))
    states["close_after"] = closed
    do(closed, Event("close", 0), False)
    changed = do(do(foreign_applied, Event("foreign_b", fi, fj)), Event("foreign_a", fi, fj))
    do(changed, Event("reemit", fi, fj), False)
    do(closed, Event("ack", 0, 0), False)
    do(bit, Event("close", 0), False)
    do(final, Event("restart", variant="ack_before"))
    restored = do(final, Event("lose_ack", 0, 0))
    restored = do(restored, Event("reemit", 0, 0))
    do(restored, Event("ack", 0, 0))
    for boundary in spec["restart_boundaries"]:
        before = states[boundary]
        after = do(before, Event("restart", variant=boundary))
        if after != before:
            raise ValueError("restart durable snapshot differs")
        results.append({"kind": "restart", "boundary": boundary, "executions": 1,
                        "before": describe(before), "after": describe(after)})
    # Queue occupancy reaches two independently for envelope and ACK under this bound.
    concrete = initial(1, action)
    queue_events = [Event("admit", 0), Event("origin_final", 0), Event("redeliver_env", 0, 0),
                    Event("apply", 0, 0), Event("apply", 0, 0)]
    history = []
    for event in queue_events:
        before = concrete
        result = step(before, event, action, concrete=True)
        if not result.accepted or edge_fault(before, event, result, action, True):
            raise ValueError("two-copy control differs")
        concrete = result.state
        history.append({"event": event._asdict(), "state": describe(concrete)})
    if max(h["state"]["effects"][0]["legs"][0]["env"] for h in history) != 2 or concrete.effects[0].legs[0].ack != 2:
        raise ValueError("two-copy witness absent")
    results.append({"kind": "two_copy_queue", "trace": history})
    return results


def trace_to(parents, state):
    trace = []
    while parents[state] is not None:
        before, event, raw_after = parents[state]
        trace.append({"event": event._asdict(), "before": describe(before),
                      "raw_after": describe(raw_after), "after": describe(state)})
        state = before
    return list(reversed(trace))


def replay(trace, assertion, action, legs, concrete, mutant, spec, foreign_leg):
    state = initial(legs, action)
    divergence = None
    for index, item in enumerate(trace):
        before, raw_after, after = decode(item["before"]), decode(item["raw_after"]), decode(item["after"])
        event = Event(**item["event"])
        if state != before:
            raise ValueError("counterexample discontinuity")
        actual = step(state, event, action, concrete, mutant)
        if actual.state != raw_after or canonical(raw_after, legs, foreign_leg) != after:
            raise ValueError("counterexample edge differs")
        control = step(state, event, action, concrete, "healthy")
        if actual != control and divergence is None:
            divergence = index
        state = after
    if assertion == "restored_progress":
        if not progress_obligations(state, action):
            raise ValueError("progress witness has no eligible pending obligation")
        faulty = [(e, step(state, e, action, concrete, mutant))
                  for e in events(state, legs, mutant, concrete, spec["restart_boundaries"], action, foreign_leg)]
        if progress_obstruction(state, faulty, action) is None:
            raise ValueError("mutant progress obstruction does not replay")
        healthy = [(e, step(state, e, action, concrete))
                   for e in events(state, legs, "healthy", concrete, spec["restart_boundaries"], action, foreign_leg)]
        if progress_obstruction(state, healthy, action) is not None:
            raise ValueError("healthy restored-progress control absent")
        divergence = len(trace)
    elif not trace or (r3_s2_edge_fault(decode(trace[-1]["before"]), Event(**trace[-1]["event"]),
                                        step(decode(trace[-1]["before"]), Event(**trace[-1]["event"]), action, concrete, mutant).state)
                       or edge_fault(decode(trace[-1]["before"]), Event(**trace[-1]["event"]),
                                  step(decode(trace[-1]["before"]), Event(**trace[-1]["event"]), action, concrete, mutant),
                                  action, concrete)) != assertion:
        raise ValueError("intended counterexample assertion does not replay")
    if divergence is None:
        raise ValueError("witness has no healthy-control divergence")
    return {"trace_reproduced": True, "healthy_divergence_index": divergence,
            "scope": "same checker replay; not independent reproduction"}


def projection_check(before, event, result, action):
    if before == result.state:
        return True
    p, q = project(before), project(result.state)
    if event.kind == "redeliver_env":
        return p == q
    if event.kind == "apply" and before.effects[event.effect].legs[event.leg].applied:
        counterpart = Event("reemit", event.effect, event.leg)
    else:
        counterpart = event
    # Concrete unfinal queues are erased until finalization; global queue-only
    # changes are stutters. A concrete nonstutter must have a quotient edge.
    if p == q:
        return True
    return step(p, counterpart, action).state == q


def input_key(event):
    return f"{event.kind}:{event.effect}:{event.leg}:{event.variant}:{event.locus}"


def required_inputs(spec, legs, foreign_leg):
    """Required inventory comes from SPEC, not an observed event set."""
    required = set()
    for i in range(spec["bounds"]["effects"]):
        for locus in spec["domains"]:
            if locus in ("destination_replay", "ack_consumption"):
                continue
            for domain in spec["domain_classes"]:
                variant = "" if domain == "valid" else domain+"_domain"
                required.add(input_key(Event("admit", i, variant=variant, locus=locus)))
        for variant in ("underfunded", "authority_absent"):
            required.add(input_key(Event("admit", i, variant=variant)))
        required.add(f"partition:closed_effect_close:{i}")
        required.add(f"partition:valid_duplicate_admit:{i}")
        required.add(f"partition:discarded_origin_admit:{i}")
        for j in range(legs):
            for kind, variants, locus in (("apply", spec["hostile_apply_variants"], "destination_replay"),
                                           ("ack", spec["hostile_ack_variants"], "ack_consumption")):
                for variant in [""]+variants:
                    required.add(input_key(Event(kind, i, j, variant, locus)))
            if (i, j) == foreign_leg:
                for kind in ("foreign_b", "foreign_a"):
                    required.add(input_key(Event(kind, i, j)))
                required.add(f"partition:foreign_role_reemit:{i}:{j}")
    return required | r3_required_inputs(spec, legs)


def explore(spec, action, legs, concrete, mutant, out, foreign_leg, smoke=False, limit_states=None, graph_only=False):
    began = time.monotonic()
    cap = scoped_caps(spec, legs)
    max_states = cap["max_states"] if limit_states is None else min(limit_states, cap["max_states"])
    start = initial(legs, action)
    parents, ids = {start: None}, {start: 0}
    queue = deque([start])
    edges, checks, progress, role_blocked = 0, 0, 0, 0
    started, fully_expanded = 0, 0
    closed_states, both_closed = 0, 0
    depths = {start: 0}
    max_expanded_depth = 0
    blocked_legs, obligation_checks = Counter(), Counter()
    progress_witness = None
    event_counts = Counter()
    input_counts = Counter()
    if smoke:
        samples = list(events(start, legs, mutant, concrete, spec["restart_boundaries"], action, foreign_leg))
        for event in samples:
            result = step(start, event, action, concrete, mutant)
            if not isinstance(result, Decision):
                raise ValueError("invalid transition shape")
        return {"status": "smoke_only", "states": 1, "edges": len(samples),
                "graph_assertions_evaluated": 0,
                "input_controls": controls(spec, action, foreign_leg) if mutant == "healthy" and not graph_only else [],
                "graph_only": graph_only}
    out.mkdir(exist_ok=False)
    nodes_path, edges_path = out/"states.jsonl.gz", out/"edges.jsonl.gz"
    status, assertion, trace = "exhausted", None, []
    with gzip.open(nodes_path, "wt", compresslevel=1) as nodes, gzip.open(edges_path, "wt", compresslevel=1) as edgefile:
        nodes.write(json.dumps({"id": 0, "state": describe(start)}, separators=(",", ":"))+"\n")
        stop = False
        while queue and not stop:
            state = queue.popleft()
            started += 1
            actions = list(events(state, legs, mutant, concrete, spec["restart_boundaries"], action, foreign_leg))
            successors = [(event, step(state, event, action, concrete, mutant)) for event in actions]
            for event, result in successors:
                raw = result.state
                nxt = state if raw == state else canonical(raw, legs, foreign_leg)
                fault = (r3_s2_edge_fault(state, event, raw) or
                         edge_fault(state, event, result, action, concrete))
                if event.kind in ("foreign_a", "foreign_b") and (event.effect, event.leg) != foreign_leg:
                    fault = "foreign_selector_bound"
                if concrete and mutant == "healthy":
                    checks += 1
                    if not projection_check(state, event, result, action):
                        fault = fault or "queue_projection"
                if nxt not in parents:
                    if len(parents) >= max_states:
                        status, stop = "incomplete_state_cutoff", True
                        break
                    parents[nxt] = (state, event, raw)
                    ids[nxt] = len(ids)
                    depths[nxt] = depths[state] + 1
                    nclosed = sum(bool(e.closed) for e in nxt.effects)
                    closed_states += nclosed > 0
                    both_closed += nclosed == 2
                    queue.append(nxt)
                    nodes.write(json.dumps({"id": ids[nxt], "state": describe(nxt)}, separators=(",", ":"))+"\n")
                edges += 1
                event_counts[event.kind+":"+event.variant] += 1
                input_counts[input_key(event)] += 1
                if event.kind == "admit" and not event.variant:
                    if state.effects[event.effect].origin or state.effects[event.effect].discarded:
                        input_counts[f"partition:valid_duplicate_admit:{event.effect}"] += 1
                    if state.effects[event.effect].discarded:
                        input_counts[f"partition:discarded_origin_admit:{event.effect}"] += 1
                if event.kind == "close" and state.effects[event.effect].closed:
                    input_counts[f"partition:closed_effect_close:{event.effect}"] += 1
                if event.kind == "reemit":
                    leg = state.effects[event.effect].legs[event.leg]
                    if leg.applied and leg.role != expected_role(action):
                        input_counts[f"partition:foreign_role_reemit:{event.effect}:{event.leg}"] += 1
                edgefile.write(json.dumps({"from": ids[state], "event": event._asdict(),
                                          "to": ids[nxt], "accepted": result.accepted,
                                          "assertion": fault}, separators=(",", ":"))+"\n")
                if fault:
                    status, assertion, stop = "counterexample", fault, True
                    trace = trace_to(parents, state)+[{"event": event._asdict(), "before": describe(state),
                                                      "raw_after": describe(raw), "after": describe(nxt)}]
                    break
                if time.monotonic()-began >= cap["max_seconds"]:
                    status, stop = "incomplete_time_cutoff", True
                    break
            # Safety has priority over a rank obstruction on an unsafe edge.
            # A mutation must be caught by its intended assertion, not hidden
            # behind the pending-rank abstraction at the preceding state.
            blocked = [(i, j) for i, effect in enumerate(state.effects)
                       if effect.origin == 2 and effect.opened
                       for j, leg in enumerate(effect.legs) if leg_rank(leg) and not leg_eligible(leg, action)]
            role_blocked += bool(blocked)
            blocked_legs.update(f"{i}:{j}" for i, j in blocked)
            if not stop:
                fully_expanded += 1
                max_expanded_depth = max(max_expanded_depth, depths[state])
                obligations = progress_obligations(state, action)
                progress += bool(obligations)
                obligation_checks.update(":".join(map(str, o)) for o in obligations)
                progress_witness = progress_obstruction(state, successors, action)
                if progress_witness is not None:
                    status, assertion, stop = "counterexample", "restored_progress", True
                    trace = trace_to(parents, state)
        missing = sorted(required_inputs(spec, legs, foreign_leg)-set(input_counts))
        if status == "exhausted" and mutant == "healthy" and missing:
            status = "incomplete_input_coverage"
        result = {"status": status, "assertion": assertion, "trace": trace,
                  "states": len(ids), "edges": edges, "pending_states": len(queue),
                  "restored_progress_states": progress, "queue_projection_edges_checked": checks,
                  "role_prerequisite_unavailable_states": role_blocked,
                  "elapsed_seconds": time.monotonic()-began, "event_counts": dict(event_counts),
                  "input_counts": dict(input_counts), "required_input_count": len(required_inputs(spec, legs, foreign_leg)),
                  "missing_inputs": missing,
                  "graph_only": graph_only, "foreign_leg": list(foreign_leg),
                  "blocked_leg_observations": dict(blocked_legs),
                  "progress_obligation_checks": dict(obligation_checks),
                  "progress_witness": progress_witness,
                  "depth": {"states_with_closed_effect": closed_states,
                            "states_with_both_closed": both_closed,
                            "never_expanded_states": len(ids)-started,
                            "partially_expanded_states": started-fully_expanded,
                            "unexpanded_frontier": len(ids)-fully_expanded,
                            "fully_expanded_states": fully_expanded,
                            "max_discovered_depth": max(depths.values()),
                            "max_fully_expanded_depth": max_expanded_depth},
                  "caps": {"states": max_states, "seconds": cap["max_seconds"]},
                  "state_file": str(nodes_path), "edge_file": str(edges_path),
                  "abstraction": "concrete two-copy queue" if concrete else "protected-state transport/restart quotient",
                  "restart_scope": "stuttering graph edges; one execution per named boundary in controls; partial persistence excluded"}
    result["state_file_sha256"], result["edge_file_sha256"] = sha(nodes_path), sha(edges_path)
    if status == "counterexample" and mutant != "healthy":
        result["replay"] = replay(trace, assertion, action, legs, concrete, mutant, spec, foreign_leg)
    if status == "exhausted" and mutant == "healthy" and not graph_only:
        result["input_controls"] = controls(spec, action, foreign_leg)
    (out/"RESULT.json").write_text(json.dumps(result, indent=1)+"\n")
    return result


def cases(spec):
    templates = [(action, legs, False) for action in ("grant", "revoke") for legs in (1, 2, 3)]
    templates += [(action, 1, True) for action in ("grant", "revoke")]
    healthy = []
    for action, legs, concrete in templates:
        for i in range(2):
            for j in range(legs):
                prefix = "queues_"+action if concrete else action+"_"+str(legs)
                healthy.append({"name": prefix+f"_foreign_{i}_{j}", "action": action,
                                "legs": legs, "concrete": concrete, "mutant": "healthy",
                                "foreign_leg": [i, j]})
    mutations = [{"name": "mutant_"+name, "action": "grant", "legs": 2,
                  "concrete": False, "mutant": name, "foreign_leg": [0, 0],
                  "expected_assertion": expected}
                 for name, expected in spec["mutants"].items() if name != "U_foreign_application"]
    # U must expose the foreign identity guard separately on every bounded leg.
    mutations += [{**case, "name": "mutant_U_"+case["name"], "mutant": "U_foreign_application",
                   "expected_assertion": spec["mutants"]["U_foreign_application"]} for case in healthy]
    return mutations+healthy  # Expose oracle interactions before long healthy graphs.


def suite(args, manifest, spec):
    base = Path(args.manifest).resolve().parent
    out = Path(args.output).absolute()
    if not out.is_relative_to(base) or out != out.resolve():
        raise ValueError("suite output must remain in the admitted evidence increment")
    out.mkdir(exist_ok=False)
    results = []
    with (out/"EXECUTIONS.jsonl").open("x") as log:
        for case in cases(spec):
            argv = [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                    "--manifest", str(Path(args.manifest).resolve()), "--action", case["action"],
                    "--legs", str(case["legs"]), "--mutant", case["mutant"],
                    "--foreign-leg", ":".join(map(str, case["foreign_leg"]))]
            if case["concrete"]:
                argv.append("--concrete")
            if case["mutant"] != "healthy":
                argv.append("--graph-only")
            for smoke in (True, False):
                command = argv+["--smoke"] if smoke else argv+["--output", str(out/case["name"])]
                run = subprocess.run(command, cwd=base, capture_output=True, text=True)
                raw = {"argv": command, "cwd": str(base), "exit": run.returncode,
                       "stdout": run.stdout, "stderr": run.stderr,
                       "stdout_sha256": hashlib.sha256(run.stdout.encode()).hexdigest(),
                       "stderr_sha256": hashlib.sha256(run.stderr.encode()).hexdigest()}
                log.write(json.dumps(raw)+"\n")
                log.flush()
                if run.returncode not in (0, 1, 3):
                    raise ValueError("tool error retained; stop dependent suite steps")
                payload = json.loads(run.stdout)["result"]
                if smoke:
                    if run.returncode or payload["status"] != "smoke_only":
                        raise ValueError("smoke gate differs; stop")
                    continue
                status = payload["status"]
                item = {**case, "status": status, "states": payload["states"], "edges": payload["edges"],
                        "elapsed_seconds": payload["elapsed_seconds"], "depth": payload["depth"], "result": str(out/case["name"]/"RESULT.json")}
                if status.startswith("incomplete_"):
                    item["verdict"] = "incomplete; no safety/progress or mutation conclusion"
                elif case["mutant"] == "healthy":
                    if status != "exhausted" or run.returncode:
                        raise ValueError("healthy counterexample retained; stop dependent suite steps")
                    item["verdict"] = "bounded relation exhausted; no native/acceptance credit"
                else:
                    if status != "counterexample" or payload["assertion"] != case["expected_assertion"] or run.returncode != 1:
                        raise ValueError("mutation outcome differs; retain and diagnose before proceeding")
                    item["assertion"] = payload["assertion"]
                    item["replay"] = payload["replay"]
                    item["verdict"] = "intended model assertion counterexample; no product mutation credit"
                results.append(item)
                print(json.dumps(item), flush=True)
    summary = {"checker_sha256": sha(__file__), "manifest_sha256": sha(args.manifest),
               "spec_sha256": sha(manifest["spec_path"]), "scope": spec["scope"],
               "bounds": spec["bounds"], "results": results, "native_execution": False,
               "limitations": spec["limitations"]}
    (out/"RESULTS.json").write_text(json.dumps(summary, indent=1)+"\n")
    return summary


def r3_gz_content_sha256(path):
    with gzip.open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def r3_cases(spec):
    """Healthy graphs (16 at 120 s, 12 three-leg at 900 s as the retained
    evidence ran them), every retained mutant, and every r3 fault switch."""
    out = []
    for case in cases(spec):
        kind = "healthy" if case["mutant"] == "healthy" else "retained_mutant"
        out.append({**case, "kind": kind, "seconds": 900 if kind == "healthy" and case["legs"] == 3 else 120})
    # Retained three-leg witnesses for the 36 families (three_leg_900/MUTANT_PLAN.json).
    for name, expected in spec["mutants"].items():
        if name != "U_foreign_application":
            out.append({"name": f"mutant_{name}_grant_3_foreign_0_0", "action": "grant", "legs": 3,
                        "concrete": False, "mutant": name, "foreign_leg": [0, 0],
                        "expected_assertion": expected, "kind": "retained_mutant", "seconds": 120})
    for fault in R3_PROOF_FAULTS:
        for action in ("grant", "revoke"):
            for legs in (1, 2, 3):
                out.append({"name": f"r3_{fault}_{action}_{legs}", "action": action, "legs": legs,
                            "concrete": False, "mutant": fault, "foreign_leg": [0, 0],
                            "expected_assertion": "r3_proof_refused_unchanged", "kind": "r3_fault",
                            "seconds": 120})
    # Locus-scoped switches: each guard is shown sensitive at every locus.
    for scoped in r3_scoped_faults():
        for action in ("grant", "revoke"):
            out.append({"name": f"r3_{scoped.replace('@', '_at_')}_{action}_3", "action": action, "legs": 3,
                        "concrete": False, "mutant": scoped, "foreign_leg": [0, 0],
                        "expected_assertion": "r3_proof_refused_unchanged", "kind": "r3_fault",
                        "seconds": 120})
    return out


def r3_suite(args, manifest):
    """Each case in its own isolated interpreter; at most 4 concurrent cases
    (owner three-leg time ruling, SPEC_900 time_ruling.max_concurrent_cases)."""
    import concurrent.futures
    import threading
    base = Path(args.manifest).resolve().parent
    out = Path(args.output).absolute()
    if not out.is_relative_to(base) or out != out.resolve():
        raise ValueError("suite output must remain in the admitted evidence increment")
    m900 = Path(args.manifest_900).resolve()
    if m900.parent != base:
        raise ValueError("900-second manifest must sit beside the 120-second manifest")
    manifest_900, spec_900 = load(m900, 3)
    spec = read_json(checked_path(manifest["spec_path"]))
    retained = manifest["retained_healthy"]
    for name, item in retained.items():
        if sha(checked_path(item["states_file"])) != item["states_file_sha256"]:
            raise ValueError("retained state file identity differs: " + name)
    out.mkdir(exist_ok=False)
    (out/"graphs").mkdir()
    lock = threading.Lock()
    log = (out/"EXECUTIONS.jsonl").open("x")
    began = time.monotonic()

    def run(case):
        chosen = m900 if case["seconds"] == 900 else Path(args.manifest).resolve()
        argv = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--manifest", str(chosen),
                "--action", case["action"], "--legs", str(case["legs"]), "--mutant", case["mutant"],
                "--foreign-leg", ":".join(map(str, case["foreign_leg"])),
                "--output", str(out/"graphs"/case["name"])]
        if case["concrete"]:
            argv.append("--concrete")
        if case["mutant"] != "healthy":
            argv.append("--graph-only")
        t0 = time.monotonic()
        proc = subprocess.run(argv, cwd=base, capture_output=True, text=True)
        wall = time.monotonic()-t0
        with lock:
            log.write(json.dumps({"case": case["name"], "argv": argv[3:], "exit": proc.returncode,
                                  "stdout_sha256": hashlib.sha256(proc.stdout.encode()).hexdigest(),
                                  "stderr": proc.stderr, "wall_seconds": wall})+"\n")
            log.flush()
        if proc.returncode not in (0, 1, 3):
            raise ValueError("tool error in case " + case["name"] + ": " + proc.stderr)
        payload = json.loads(proc.stdout)["result"]
        static_failed = sorted(x["assertion"] for x in payload["r3_static"] if not x["holds"])
        item = {"kind": case["kind"], "route": case["name"], "mode": case["mutant"],
                "action": case["action"], "legs": case["legs"], "concrete": case["concrete"],
                "foreign_leg": case["foreign_leg"], "cap_seconds": case["seconds"],
                "exit": proc.returncode, "status": payload["status"], "assertion": payload["assertion"],
                "required_assertion": case.get("expected_assertion"), "states_seen": payload["states"],
                "edges_examined": payload["edges"], "runtime_seconds": round(payload["elapsed_seconds"], 3),
                "wall_seconds": round(wall, 3), "trace_length": len(payload["trace"]) or None,
                "static_failed": static_failed}
        if case["kind"] == "healthy":
            ref = retained[case["name"]]
            mine = r3_gz_content_sha256(out/"graphs"/case["name"]/"states.jsonl.gz")
            same = payload["states"] == ref["states"] and mine == r3_gz_content_sha256(checked_path(ref["states_file"]))
            item.update(states_content_sha256=mine, retained_states=ref["states"],
                        retained_edges=ref["edges"], state_set_equals_retained=same,
                        missing_inputs=len(payload["missing_inputs"]),
                        required_input_count=payload["required_input_count"],
                        input_controls=len(payload.get("input_controls", [])))
            ok = (proc.returncode == 0 and payload["status"] == "exhausted" and same
                  and not payload["missing_inputs"] and not static_failed)
        else:
            ok = (proc.returncode == 1 and payload["status"] == "counterexample"
                  and payload["assertion"] == case["expected_assertion"] and "replay" in payload)
            if payload["trace"]:
                item["trace_events"] = [f'{x["event"]["kind"]}:{x["event"]["effect"]}:{x["event"]["leg"]}:'
                                        f'{x["event"]["variant"]}:{x["event"]["locus"]}' for x in payload["trace"]]
                item["retained_property_at_witness"] = state_fault(decode(payload["trace"][-1]["after"]), case["action"])
            item["replay"] = payload.get("replay")
            if case["kind"] == "r3_fault":
                ok = ok and static_failed == ["r3_proof_admission_table"]
        item["as_expected"] = ok
        with lock:
            print(json.dumps(item, sort_keys=True), flush=True)
        return item

    todo = r3_cases(spec)
    # Selection only partitions the same case list across invocations.
    if args.r3_select == "short":
        todo = [c for c in todo if c["seconds"] != 900]
    elif args.r3_select == "three_leg":
        todo = [c for c in todo if c["seconds"] == 900]
    # Long healthy three-leg graphs first, so the pool stays full.
    todo.sort(key=lambda c: (-c["seconds"], c["kind"] != "healthy"))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(run, todo))
    log.close()
    final = {"scope": "SP2-17 S2 r3 executable defensive cases (C-2); analysis only, no native execution",
             "selection": args.r3_select, "case_count": len(results),
             "bounds": spec["bounds"], "r3_bounds": {"authority_set_size_max": R3_NMAX,
             "threshold_rules_per_size_vector": len(r3_rules())},
             "checker_sha256": sha(__file__), "manifest_sha256": sha(args.manifest),
             "manifest_900_sha256": sha(m900), "spec_sha256": sha(manifest["spec_path"]),
             "spec_900_sha256": sha(manifest_900["spec_path"]),
             "executions_sha256": sha(out/"EXECUTIONS.jsonl"), "suite_wall_seconds": round(time.monotonic()-began, 1),
             "all_as_expected": all(r["as_expected"] for r in results),
             "results": results, "native_execution": False}
    (out/"RESULTS_R3.json").write_text(json.dumps(final, indent=1, sort_keys=True)+"\n")
    if not final["all_as_expected"]:
        raise ValueError("unexpected outcome; see RESULTS_R3.json")
    return final


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--action", choices=("grant", "revoke"), default="grant")
    parser.add_argument("--legs", type=int, choices=(1, 2, 3), default=3)
    parser.add_argument("--mutant", default="healthy")
    parser.add_argument("--foreign-leg", required=True, help="zero-based effect:target leg; exactly one pair per run")
    parser.add_argument("--concrete", action="store_true")
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--suite", action="store_true")
    parser.add_argument("--cutoff-control", action="store_true")
    parser.add_argument("--graph-only", action="store_true",
                        help="omit supplemental fixed controls; all graph assertions and hostile inputs remain")
    parser.add_argument("--output")
    parser.add_argument("--r3-suite", action="store_true")
    parser.add_argument("--manifest-900", help="r3 suite: SPEC_900 manifest for three-leg healthy graphs")
    parser.add_argument("--r3-select", choices=("all", "short", "three_leg"), default="all",
                        help="r3 suite: all cases, all but the 900-second three-leg healthy graphs, or only those")
    args = parser.parse_args()
    if args.r3_suite:
        if not args.output or not args.manifest_900:
            raise ValueError("r3 suite requires --output and --manifest-900")
        manifest, spec = load(args.manifest, 1)
        r3_suite(args, manifest)
        return 0
    manifest, spec = load(args.manifest, args.legs)
    foreign_leg = tuple(int(x) for x in args.foreign_leg.split(":"))
    if len(foreign_leg) != 2 or foreign_leg[0] not in range(2) or foreign_leg[1] not in range(args.legs):
        raise ValueError("foreign leg must name one effect/target pair within this run")
    if args.mutant not in {"healthy", *spec["mutants"], *R3_PROOF_FAULTS, *r3_scoped_faults()}:
        raise ValueError("undeclared mutation")
    if args.concrete and args.legs != 1:
        raise ValueError("concrete queue graph scope is two effects/one target each")
    if args.suite:
        if spec["operational_caps"]["max_seconds"] != 120:
            raise ValueError("mixed suite requires 120 seconds; invoke legs=3 cases separately for 900")
        if not args.output:
            raise ValueError("suite output required")
        suite(args, manifest, spec)
        return 0
    out = Path(args.output).absolute() if args.output else None
    base = Path(args.manifest).resolve().parent
    if not args.smoke and (out is None or not out.is_relative_to(base) or out != out.resolve()):
        raise ValueError("case output must remain in the admitted evidence increment")
    result = explore(spec, args.action, args.legs, args.concrete, args.mutant, out, foreign_leg,
                     smoke=args.smoke, limit_states=1 if args.cutoff_control else None,
                     graph_only=args.graph_only)
    # r3 static assertion: exhaustive proof-admission table (C-2).
    result["r3_static"] = [r3_proof_table("" if args.mutant == "healthy" else r3_scoped(args.mutant)[0])]
    if result["status"] == "exhausted" and not result["r3_static"][0]["holds"]:
        result.update(status="counterexample", assertion="r3_proof_admission_table")
    print(json.dumps({"checker_sha256": sha(__file__), "manifest_sha256": sha(args.manifest),
                      "action": args.action, "legs": args.legs, "mutant": args.mutant,
                      "result": result}))
    return 3 if result["status"].startswith("incomplete_") else (1 if result["status"] == "counterexample" else 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as error:
        print(json.dumps({"tool_error": str(error)}), file=sys.stderr)
        sys.exit(2)
