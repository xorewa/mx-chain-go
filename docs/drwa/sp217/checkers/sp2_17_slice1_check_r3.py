#!/usr/bin/env python3
"""S1 revision 3: retained S1 finite relation plus executable defensive cases.

Revision 3 copies the retained checker qualification/tools/sec05/
sp2_17_slice1_check.py (SHA-256 aa8f0e08...0ae5, unchanged) and adds the
SP2-17 hostile adequacy review cases C-1, C-2 and C-3 (r3 block below). Every
r3 input is refused in the healthy relation by a real guard, so the healthy
state set equals the retained one; each r3 fault switch removes one guard and
must be detected. Analysis only, never native qualification.

Owner-authorized S1 finite relation; analysis only, never native qualification.

The immutable SPEC.json supplies the bounds, source clauses and independently
declared assertions/mutant expectations. Integers below are coefficients of
symbolic vectors or finite proof categories, not protocol values or encodings.
No MultiversX code, endpoint, native binary or product module is executed.
"""
import argparse
from collections import Counter, deque
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import NamedTuple


class Effect(NamedTuple):
    admitted: int = 0
    barrier: int = 0
    origin_final: int = 0
    opened: int = 0
    debit: int = 0
    destination: int = 0       # analysis: 0 absent, 1 credit, 2 denial/return
    destination_final: int = 0
    applications: int = 0
    credited: int = 0
    refunded: int = 0
    misdirected: int = 0
    terminal: int = 0          # analysis: 0 pending/absent, 1 settled, 2 refunded
    terminal_final: int = 0
    completions: int = 0
    terminal_origin: int = -1
    forward: int = 0
    receipt: int = 0
    refund: int = 0
    aborted: int = 0           # analysis remembers a discarded origin context


class State(NamedTuple):
    effects: tuple
    evidence: int = 1
    resources: int = 1
    crashed: int = 0
    replaced: int = 0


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


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def strict_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key: " + key)
        out[key] = value
    return out


def load_inputs(manifest_path):
    path = Path(manifest_path).resolve(strict=True)
    manifest = json.loads(path.read_text(), object_pairs_hook=strict_object)
    for entry in manifest["inputs"]:
        p = Path(entry["path"])
        if p.is_symlink() or sha(p) != entry["sha256"]:
            raise ValueError("input identity differs: " + str(p))
    if sha(__file__) != manifest["checker_sha256"]:
        raise ValueError("checker identity differs")
    spec = json.loads(Path(manifest["spec_path"]).read_text(),
                      object_pairs_hook=strict_object)
    if spec["bounds"] != {"effects": 2, "message_copies": 2,
                          "restarts": 1, "replacements": 1}:
        raise ValueError("bounds differ from the approved checker scope")
    return manifest, spec


def put(state, index, effect):
    effects = list(state.effects)
    effects[index] = effect
    return state._replace(effects=tuple(effects))


def initial(spec):
    return State(tuple(Effect() for _ in range(spec["bounds"]["effects"])))


def rollback_projection(effect, kind):
    if kind in ("origin", "same"):
        return Effect(aborted=1)
    if kind == "destination":
        return effect._replace(destination=0, destination_final=0, applications=0,
                               credited=0, receipt=0, refund=0)
    return effect._replace(opened=1, terminal=0, terminal_final=0, refunded=0,
                           misdirected=0, completions=0, terminal_origin=-1)


def shared_replacements(state, route, mutant):
    if state.replaced:
        return
    options = []
    for effect in state.effects:
        kinds = []
        if route == "same_shard":
            if effect.admitted and not effect.terminal_final:
                kinds.append("same")
        else:
            if effect.admitted and not effect.origin_final:
                kinds.append("origin")
            if effect.destination and not effect.destination_final:
                kinds.append("destination")
            if effect.terminal and not effect.terminal_final:
                kinds.append("completion")
        options.append(kinds)
    for first in options[0]:
        for second in options[1]:
            # Destination and source projections cannot share an execution block.
            if (first == "destination") != (second == "destination"):
                continue
            effects = list(state.effects)
            effects[0] = rollback_projection(effects[0], first)
            if mutant != "shared_rollback":
                effects[1] = rollback_projection(effects[1], second)
            yield f"replace_shared_{first}_{second}", "fault", state._replace(
                effects=tuple(effects), replaced=1)


def edge_fault(before, event, after):
    if not event.startswith("replace_shared_"):
        return None
    kinds = event.removeprefix("replace_shared_").split("_")
    # Independent postconditions, not a call to the transition's rollback helper.
    for i, kind in enumerate(kinds):
        old, new = before.effects[i], after.effects[i]
        if kind in ("origin", "same"):
            valid = new.aborted and not any((new.admitted, new.debit, new.opened,
                new.credited, new.refunded, new.terminal, new.barrier, new.completions))
        elif kind == "destination":
            valid = not any((new.destination, new.destination_final, new.applications,
                             new.credited, new.receipt, new.refund)) and new.debit == old.debit
        else:
            valid = new.opened and not any((new.terminal, new.terminal_final,
                new.refunded, new.misdirected, new.completions)) and new.terminal_origin == -1
        if not valid:
            return "shared_block_rollback"
    return None


# --- S1-specific r3 cases -------------------------------------------------
# C-3 (Security Spec L303; review L74-79, L104): each declared hostile input
# is a submission whose one named field is invalid. The validator checks every
# field separately; fault r3_accept_<field> removes that one check. A wrongly
# accepted submission becomes an authoritative admission (first or repeated).
# C-1 (review L102): the destination incoming item and the completion outcome
# are re-presented after consumption with one unauthenticated field varied.
# C-2 (review L103): hostile proofs at every canonical-evidence step (origin
# finality O3, destination outcome finality, completion finality; same-shard
# block finality), owner entry 242 included.
RETAINED_HEALTHY_STATE_SETS = {
    # evidence/sp2_17_slice1_2026-10-29_codex/sec05_authorized/run_current/RESULTS.json
    "cross_shard": "0a04091f296bf3445aaafc8ba814d2a6924f9a2aa80865295e831dc54def1d88",
    "same_shard": "1e9da703070be1efa3bc6342222afb0f2a5525cda9a58632b79d38b0570952ac",
}


def r3_faults(spec, route):
    faults = {"r3_accept_" + name: "r3_hostile_input_refused_unchanged"
              for name in spec["hostile_inputs"]}
    faults.update({name: "r3_proof_refused_unchanged" for name in R3_PROOF_FAULTS})
    if route == "cross_shard":
        faults[R3_KEY_FAULT] = "r3_replay_refused_unchanged"
    return faults


def r3_submission_accepted(bad, field_names, fault):
    fields = {name: name != bad for name in field_names}  # True: field valid
    return all(valid or fault == "r3_accept_" + name for name, valid in fields.items())


def r3_wrong_admission(state, i, route):
    effect = state.effects[i]
    if effect.admitted:
        new = effect._replace(debit=effect.debit+1)
    elif route == "same_shard":
        new = Effect(admitted=1, barrier=1, debit=1, destination=1, applications=1,
                     credited=1, terminal=1, completions=1, terminal_origin=i)
    else:
        new = Effect(admitted=1, barrier=1, opened=1, debit=1, forward=1)
    return put(state, i, new)


def r3_s1_edge_fault(before, event, after):
    if event.startswith("hostile_") and after != before:
        return "r3_hostile_input_refused_unchanged"
    return r3_edge_fault(before, event, after)


def r3_s1_auth_domain(spec, route):
    kinds = ("forward", "outcome") if route == "cross_shard" else ()
    return [(kind, i) for kind in kinds for i in range(spec["bounds"]["effects"])]


def r3_proof_steps(state, i, route, mutant):
    effect = state.effects[i]
    stages = []
    if route == "same_shard":
        if effect.admitted and not effect.terminal_final:
            stages.append(("same", effect._replace(origin_final=1, destination_final=1,
                                                   terminal_final=1)))
    else:
        if effect.admitted and not effect.origin_final:
            stages.append(("origin", effect._replace(origin_final=1)))
        if effect.destination and not effect.destination_final:
            stages.append(("outcome", effect._replace(destination_final=1)))
        if effect.terminal and not effect.terminal_final:
            stages.append(("completion", effect._replace(terminal_final=1)))
    for stage, new in stages:
        for case in R3_PROOF_CASES:
            after = put(state, i, new) if r3_proof_accepted(case, mutant) else state
            yield f"r3_proof_{case}_{stage}_{i}", "hostile", after


def r3_replay_steps(state, i, route, mutant):
    if route != "cross_shard":
        return
    effect = state.effects[i]
    if effect.applications:
        refused = r3_replay_refused(("forward", i), (0,), mutant)
        after = state if refused else put(state, i, effect._replace(
            applications=effect.applications+1, credited=effect.credited+1))
        yield f"r3_replay_forward_{i}", "hostile", after
    if effect.completions and effect.terminal:
        refused = r3_replay_refused(("outcome", i), (0,), mutant)
        after = state if refused else put(state, i, effect._replace(
            completions=effect.completions+1,
            refunded=effect.refunded+(effect.terminal == 2)))
        yield f"r3_replay_outcome_{i}", "hostile", after


def transitions(state, spec, route, mutant):
    """Yield (event, category, successor); categories bound progress claims."""
    copies = spec["bounds"]["message_copies"]
    yield "evidence_availability", "availability", state._replace(evidence=1-state.evidence)
    yield "resource_availability", "availability", state._replace(resources=1-state.resources)
    if not state.crashed:
        # Durable projection survives; unsupported/unavailable inputs block use.
        yield "crash_restart", "fault", state._replace(crashed=1, evidence=0, resources=0)
    yield from shared_replacements(state, route, mutant)
    for i, effect in enumerate(state.effects):
        for bad in spec["hostile_inputs"]:
            # Invalid input never becomes an authoritative context or new work.
            # r3: refused by the field validator, not by construction (C-3).
            if r3_submission_accepted(bad, spec["hostile_inputs"], mutant):
                yield f"hostile_{bad}_{i}", "hostile", r3_wrong_admission(state, i, route)
            else:
                yield f"hostile_{bad}_{i}", "hostile", state
        yield from r3_proof_steps(state, i, route, mutant)
        yield from r3_replay_steps(state, i, route, mutant)
        if effect.admitted:
            yield f"source_certificate_expires_after_debit_{i}", "hostile", state
            yield f"source_only_restriction_after_debit_{i}", "hostile", state

        may_admit = not effect.aborted and not effect.barrier
        if mutant == "source_replay" and effect.admitted:
            may_admit = True
        if state.resources and may_admit:
            if effect.admitted:
                # Guard mutation: a second accepted debit for the same context.
                new = effect._replace(debit=effect.debit+1)
            elif route == "same_shard":
                new = Effect(admitted=1, barrier=1, debit=1, destination=1,
                             applications=1, credited=1, terminal=1,
                             completions=1, terminal_origin=i)
                if mutant == "same_atomicity":
                    new = new._replace(destination=0, applications=0, credited=0,
                                       terminal=0, completions=0, terminal_origin=-1)
            else:
                new = Effect(admitted=1, barrier=1, opened=1, debit=1, forward=1)
            yield f"source_admit_{i}", "external", put(state, i, new)
        # Failed pre-debit/atomic application is a no-value/protected-state step.
        yield f"source_admission_failure_{i}", "attempt", state

        if route == "same_shard":
            if not effect.admitted and not effect.aborted and state.resources:
                for factor in spec["destination_denial_factors"]:
                    yield f"same_destination_denial_{factor}_{i}", "attempt", state
            if effect.admitted and not effect.terminal_final and state.evidence:
                new = effect._replace(origin_final=1, destination_final=1,
                                      terminal_final=1)
                yield f"same_block_final_{i}", "progress", put(state, i, new)
            if effect.admitted and not effect.terminal_final and not state.replaced:
                # Source, destination and every dependent projection revert.
                new = put(state, i, Effect(aborted=1))._replace(replaced=1)
                yield f"replace_same_block_{i}", "fault", new
            yield f"same_atomic_failure_{i}", "attempt", state
            continue

        if effect.admitted and not effect.origin_final and state.evidence:
            yield f"origin_final_{i}", "progress", put(state, i, effect._replace(origin_final=1))
        if effect.admitted and not effect.origin_final and not state.replaced:
            # Old raw bytes can still be hostile inputs, never a fresh context.
            yield f"replace_origin_{i}", "fault", put(state, i, Effect(aborted=1))._replace(replaced=1)

        if effect.admitted and effect.origin_final and effect.forward < copies:
            category = "progress" if not effect.destination and not effect.forward else "duplicate"
            yield f"redeliver_forward_{i}", category, put(state, i, effect._replace(forward=effect.forward+1))
        origin_ok = effect.origin_final or mutant == "canonical_forward"
        if effect.admitted and effect.forward and origin_ok and state.evidence and state.resources:
            if not effect.destination or mutant == "destination_dedup":
                choices = [(1, "success")] + [(2, "denial_"+factor)
                    for factor in spec["destination_denial_factors"]]
                for outcome, label in choices:
                    new = effect._replace(destination=outcome, destination_final=0,
                        applications=effect.applications+1,
                        credited=effect.credited+(outcome == 1), forward=effect.forward-1,
                        receipt=min(copies, effect.receipt+(outcome == 1)),
                        refund=min(copies, effect.refund+(outcome == 2)))
                    yield f"destination_{label}_{i}", "progress", put(state, i, new)
            else:
                # Duplicate delivery changes transport multiplicity, no effect.
                yield f"consume_forward_duplicate_{i}", "duplicate", put(state, i, effect._replace(forward=effect.forward-1))
        if effect.destination and not effect.destination_final and state.evidence:
            yield f"outcome_final_{i}", "progress", put(state, i, effect._replace(destination_final=1))
        if effect.destination and not effect.destination_final and not state.replaced:
            new = effect._replace(destination=0, destination_final=0, applications=0,
                                  credited=0, receipt=0, refund=0)
            yield f"replace_destination_{i}", "fault", put(state, i, new)._replace(replaced=1)

        if effect.destination_final:
            field = "receipt" if effect.destination == 1 else "refund"
            queued = getattr(effect, field)
            if queued < copies and mutant != "restored_redrive":
                category = "progress" if not queued and not effect.terminal else "duplicate"
                yield f"redeliver_outcome_{i}", category, put(state, i, effect._replace(**{field: queued+1}))
        if effect.terminal and not effect.terminal_final and state.evidence:
            yield f"completion_final_{i}", "progress", put(state, i, effect._replace(terminal_final=1))
        if effect.terminal and not effect.terminal_final and not state.replaced:
            new = effect._replace(opened=1, terminal=0, terminal_final=0,
                                  refunded=0, misdirected=0, completions=0,
                                  terminal_origin=-1)
            yield f"replace_completion_{i}", "fault", put(state, i, new)._replace(replaced=1)

    if route != "cross_shard" or not state.evidence or not state.resources:
        return
    # Every authentic outcome is attempted against each local pending context.
    # Matching guards, rather than a message's arrival order, choose authority.
    for origin, producer in enumerate(state.effects):
        for outcome, field in ((1, "receipt"), (2, "refund")):
            if not getattr(producer, field):
                continue
            for target, consumer in enumerate(state.effects):
                context_ok = origin == target or mutant == "context_match"
                pending_ok = consumer.opened or mutant == "pending_match"
                canonical_ok = producer.destination_final or mutant == "canonical_source"
                if (consumer.admitted and origin == target and consumer.terminal and
                        not pending_ok and canonical_ok):
                    # Retire a raw duplicate without credit or protected change.
                    duplicate = producer._replace(**{field: getattr(producer, field)-1})
                    yield f"completion_duplicate_{outcome}_{origin}", "duplicate", put(state, origin, duplicate)
                if not (consumer.admitted and context_ok and pending_ok and canonical_ok):
                    continue
                effects = list(state.effects)
                effects[origin] = producer._replace(**{field: getattr(producer, field)-1})
                consumer = effects[target]
                new = consumer._replace(opened=0, terminal=outcome, terminal_final=0,
                    terminal_origin=origin, completions=consumer.completions+1,
                    refunded=consumer.refunded+(outcome == 2))
                effects[target] = new
                yield f"complete_{outcome}_{origin}_to_{target}", "progress", state._replace(effects=tuple(effects))
                # Legitimate application faults restore the entire projection,
                # retain the pending obligation and do not consume the carrier.
                yield f"completion_failure_before_credit_{outcome}_{origin}_{target}", "attempt", state
                if outcome == 2:
                    bad = state
                    if mutant == "atomic_refund":
                        bad = put(state, target, consumer._replace(opened=0, refunded=consumer.refunded+1))
                    yield f"refund_failure_after_credit_{origin}_{target}", "attempt", bad
                    if mutant == "beneficiary":
                        bad = new._replace(refunded=consumer.refunded,
                                           misdirected=consumer.misdirected+1)
                        effects[target] = bad
                        yield f"wrong_refund_beneficiary_{origin}_{target}", "hostile", state._replace(effects=tuple(effects))


def safety(state, route):
    for i, effect in enumerate(state.effects):
        if effect.debit > 1:
            return "source_debit_once"
        if effect.applications > 1:
            return "destination_once"
        if effect.completions > 1:
            return "source_completion_once"
        if effect.terminal and effect.terminal_origin != i:
            return "terminal_context"
        if route == "same_shard":
            if effect.admitted and not (
                effect.barrier == effect.debit == effect.applications == effect.credited ==
                effect.completions == effect.terminal == 1 and not effect.opened and
                not effect.refunded and not effect.misdirected and not effect.forward and
                not effect.receipt and not effect.refund and effect.destination == 1 and
                effect.origin_final == effect.destination_final == effect.terminal_final
            ):
                return "same_shard_atomicity"
        else:
            if effect.destination and not effect.origin_final:
                return "destination_origin_canonical"
            if effect.terminal and not (
                effect.destination_final and effect.destination == effect.terminal and
                effect.origin_final
            ):
                return "source_terminal_canonical"
            if effect.admitted and effect.opened != (not effect.terminal):
                return "terminal_atomicity"
            if effect.misdirected:
                return "refund_beneficiary"
            if effect.refunded != (effect.terminal == 2):
                return "terminal_atomicity"
        if effect.credited + effect.refunded + effect.misdirected > effect.debit:
            return "value_exclusivity"
        if effect.aborted and any((effect.admitted, effect.barrier, effect.debit,
                                  effect.opened, effect.destination, effect.terminal,
                                  effect.credited, effect.refunded, effect.misdirected)):
            return "terminal_atomicity"
    return None


def rank(state, route):
    total = 0
    for effect in state.effects:
        if not effect.admitted:
            continue
        if route == "same_shard":
            total += not effect.terminal_final
        elif effect.terminal:
            total += not effect.terminal_final
        elif not effect.origin_final:
            total += 8
        elif not effect.destination:
            total += 6 + (not effect.forward)
        elif not effect.destination_final:
            total += 4
        else:
            queued = effect.receipt if effect.destination == 1 else effect.refund
            total += 2 + (not queued)
    return total


def describe(state):
    return {"effects": [x._asdict() for x in state.effects],
            "evidence": state.evidence, "resources": state.resources,
            "crashed": state.crashed, "replaced": state.replaced}


def policy_controls(spec, route):
    """Short source-derived controls supplement state-quotient coverage."""
    results = []
    prefix = ["source_admit_0"]
    if route == "cross_shard":
        prefix += ["origin_final_0"]
        finish = ["destination_success_0", "outcome_final_0",
                  "complete_1_0_to_0", "completion_final_0"]
    else:
        finish = ["same_block_final_0"]
    sequences = [("source_only_changes_after_debit",
                  prefix+["source_certificate_expires_after_debit_0",
                          "source_only_restriction_after_debit_0"]+finish, 1)]
    for field in ("wrong_domain", "zero_domain", "missing_domain",
                  "wrong_time_unit", "time_overflow"):
        sequences.append(("valid_after_rejected_"+field,
                          ["hostile_"+field+"_0"]+prefix+finish, 1))
    for factor in spec["destination_denial_factors"]:
        if route == "cross_shard":
            events = prefix+["destination_denial_"+factor+"_0", "outcome_final_0",
                             "complete_2_0_to_0", "completion_final_0"]
            terminal = 2
        else:
            events = ["same_destination_denial_"+factor+"_0"]
            terminal = 0
        sequences.append(("individual_denial_"+factor, events, terminal))
    for name, events, terminal in sequences:
        state = initial(spec)
        for event in events:
            candidates = [nxt for label, _, nxt in transitions(state, spec, route, "healthy")
                          if label == event]
            if len(candidates) != 1:
                raise ValueError("policy control event unavailable or ambiguous: " + event)
            state = candidates[0]
            if safety(state, route):
                raise ValueError("policy control violates safety")
        effect = state.effects[0]
        if effect.terminal != terminal:
            raise ValueError("policy control terminal differs")
        if terminal == 1 and not (effect.credited == 1 and effect.refunded == 0):
            raise ValueError("policy success value differs")
        if terminal == 2 and not (effect.refunded == 1 and effect.credited == 0):
            raise ValueError("policy return value differs")
        if terminal == 0 and state != initial(spec):
            raise ValueError("atomic denial changed protected/value projection")
        results.append({"name": name, "events": events, "terminal": terminal,
                        "final_state": describe(state)})
    return results


def coverage_obligations(spec, route, event_counts):
    required = []
    for i in range(spec["bounds"]["effects"]):
        required += [f"hostile_{name}_{i}" for name in spec["hostile_inputs"]]
        prefix = "destination_denial_" if route == "cross_shard" else "same_destination_denial_"
        required += [f"{prefix}{name}_{i}" for name in spec["destination_denial_factors"]]
        required += [f"source_certificate_expires_after_debit_{i}",
                     f"source_only_restriction_after_debit_{i}"]
        stages = ("origin", "outcome", "completion") if route == "cross_shard" else ("same",)
        required += [f"r3_proof_{case}_{stage}_{i}" for case in R3_PROOF_CASES for stage in stages]
        if route == "cross_shard":
            required += [f"r3_replay_forward_{i}", f"r3_replay_outcome_{i}"]
    missing = [name for name in required if not event_counts.get(name)]
    if missing:
        raise ValueError("unexercised required input partition: " + ",".join(missing))
    return {"required_named_partitions": len(required), "missing": missing}


def trace_to(parents, state):
    result = []
    while parents[state] is not None:
        before, event = parents[state]
        result.append({"event": event, "before": describe(before), "after": describe(state)})
        state = before
    return list(reversed(result))


def explore(spec, route, mutant, smoke=False):
    start = initial(spec)
    parents = {start: None}
    queue = deque([start])
    edges = 0
    coverage = Counter()
    progress_states = 0
    began = time.monotonic()
    limit = spec["operational_caps"]
    if smoke:
        # Invocation/compilation gate only: an intentionally faulty relation may
        # violate a semantic assertion on its first step. That is not a smoke
        # failure, and no smoke run earns a mutant detection or safety result.
        steps = list(transitions(start, spec, route, mutant))
        if not all(isinstance(nxt, State) and len(nxt.effects) == 2
                   for _, _, nxt in steps):
            raise ValueError("invalid transition representation")
        controls = policy_controls(spec, route) if mutant == "healthy" else []
        return {"status": "smoke_only", "states_seen": 1,
                "edges_examined": len(steps), "graph_assertions_evaluated": 0,
                "policy_controls": controls}
    while queue:
        state = queue.popleft()
        fault = safety(state, route)
        next_steps = list(transitions(state, spec, route, mutant))
        if not fault and state.evidence and state.resources and rank(state, route):
            progress_states += 1
            if not any(kind == "progress" and rank(nxt, route) < rank(state, route)
                       for _, kind, nxt in next_steps):
                fault = "restored_progress"
        if fault:
            return {"status": "counterexample", "assertion": fault,
                    "trace": trace_to(parents, state), "terminal_state": describe(state),
                    "states_seen": len(parents), "edges_examined": edges}
        for event, category, nxt in next_steps:
            edges += 1
            coverage[event] += 1
            bad = (r3_s1_edge_fault(state, event, nxt) or edge_fault(state, event, nxt)
                   or safety(nxt, route))
            if not bad and category not in ("external", "availability", "fault"):
                if rank(nxt, route) > rank(state, route):
                    bad = "progress_rank"
            if bad:
                path = trace_to(parents, state)
                path.append({"event": event, "before": describe(state), "after": describe(nxt)})
                return {"status": "counterexample", "assertion": bad, "trace": path,
                        "terminal_state": describe(nxt), "states_seen": len(parents),
                        "edges_examined": edges}
            if not smoke and nxt not in parents:
                parents[nxt] = (state, event)
                queue.append(nxt)
        if len(parents) > limit["max_states"] or time.monotonic()-began > limit["max_seconds"]:
            return {"status": "resource_cutoff", "states_seen": len(parents),
                    "edges_examined": edges, "pending_states": len(queue)}
        if smoke:
            break
    digest = hashlib.sha256()
    for state in sorted(parents):
        digest.update((repr(state)+"\n").encode())
    checked_coverage = coverage_obligations(spec, route, coverage) if mutant == "healthy" else None
    controls = policy_controls(spec, route) if mutant == "healthy" else []
    return {"status": "smoke_only" if smoke else "exhausted",
            "states_seen": len(parents), "edges_examined": edges,
            "restored_progress_states": progress_states,
            "state_set_sha256": digest.hexdigest(), "event_counts": dict(sorted(coverage.items())),
            "case_coverage": checked_coverage, "policy_controls": controls,
            "elapsed_seconds": time.monotonic()-began}


def decode_state(value):
    return State(tuple(Effect(**x) for x in value["effects"]),
                 value["evidence"], value["resources"], value["crashed"], value["replaced"])


def replay(spec, route, mutant, result):
    state = initial(spec)
    healthy = state
    divergence = None
    for index, step in enumerate(result["trace"]):
        before, after = decode_state(step["before"]), decode_state(step["after"])
        if state != before:
            raise ValueError("counterexample discontinuity")
        candidates = [(event, nxt) for event, _, nxt in transitions(state, spec, route, mutant)]
        if (step["event"], after) not in candidates:
            raise ValueError("counterexample edge not reproducible")
        if divergence is None:
            controls = [nxt for event, _, nxt in transitions(healthy, spec, route, "healthy")
                        if event == step["event"]]
            if after not in controls:
                divergence = index
            else:
                healthy = after
                if safety(healthy, route):
                    raise ValueError("healthy prefix violates safety")
        state = after
    actual = safety(state, route)
    if result["trace"]:
        last = result["trace"][-1]
        before_last = decode_state(last["before"])
        actual = (r3_s1_edge_fault(before_last, last["event"], state) or
                  edge_fault(before_last, last["event"], state) or actual)
    if result["assertion"] == "restored_progress":
        steps = list(transitions(state, spec, route, mutant))
        if not (state.evidence and state.resources and rank(state, route) and
                not any(kind == "progress" and rank(nxt, route) < rank(state, route)
                        for _, kind, nxt in steps)):
            raise ValueError("progress counterexample does not reproduce")
        # The healthy relation must offer restored service at the same state.
        if not any(kind == "progress" and rank(nxt, route) < rank(state, route)
                   for _, kind, nxt in transitions(state, spec, route, "healthy")):
            raise ValueError("healthy restored-service control absent")
        divergence = len(result["trace"])
    elif actual != result["assertion"]:
        raise ValueError("counterexample assertion differs")
    if divergence is None:
        raise ValueError("mutant witness also exists under healthy relation")
    return {"mutant_trace_reproduced": True, "healthy_control_diverges_at": divergence,
            "assertion": result["assertion"]}


def suite(args, manifest, spec):
    output = Path(args.output).resolve()
    base = Path(args.manifest).resolve().parent
    if not output.is_relative_to(base):
        raise ValueError("output must remain inside the admitted evidence increment")
    output.mkdir(exist_ok=False)
    log_path = output/"EXECUTIONS.jsonl"
    results = []
    cases = [{"route": x, "name": "healthy", "required_assertion": None}
             for x in spec["healthy_routes"]] + spec["mutants"]
    with log_path.open("x") as log:
        for case in cases:
            for smoke in (True, False):
                argv = [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                        "--manifest", str(Path(args.manifest).resolve()),
                        "--route", case["route"], "--mutant", case["name"]]
                if smoke:
                    argv.append("--smoke")
                run = subprocess.run(argv, cwd=base, capture_output=True, text=True)
                record = {"argv": argv, "cwd": str(base), "exit": run.returncode,
                          "stdout": run.stdout, "stderr": run.stderr,
                          "stdout_sha256": hashlib.sha256(run.stdout.encode()).hexdigest(),
                          "stderr_sha256": hashlib.sha256(run.stderr.encode()).hexdigest()}
                log.write(json.dumps(record, sort_keys=True)+"\n")
                log.flush()
                payload = json.loads(run.stdout)
                expected_exit = 0 if smoke or case["name"] == "healthy" else 1
                expected_status = "smoke_only" if smoke else (
                    "exhausted" if case["name"] == "healthy" else "counterexample")
                if run.returncode != expected_exit or payload["result"]["status"] != expected_status:
                    raise ValueError("unexpected outcome; retained execution: " + str(log_path))
                if smoke:
                    continue
                result = payload["result"]
                item = {"route": case["route"], "mode": case["name"],
                        "status": result["status"], "states_seen": result["states_seen"],
                        "edges_examined": result["edges_examined"],
                        "execution_record_index": len(results)*2+1}
                if case["name"] != "healthy":
                    if result["assertion"] != case["required_assertion"]:
                        raise ValueError("wrong assertion detected mutant")
                    item.update(replay(spec, case["route"], case["name"], result))
                    item["trace_length"] = len(result["trace"])
                else:
                    item["state_set_sha256"] = result["state_set_sha256"]
                    item["restored_progress_states"] = result["restored_progress_states"]
                    item["case_coverage"] = result["case_coverage"]
                    item["policy_control_count"] = len(result["policy_controls"])
                results.append(item)
                print(json.dumps(item, sort_keys=True), flush=True)
    final = {"scope": spec["scope"], "bounds": spec["bounds"],
             "checker_sha256": sha(__file__), "manifest_sha256": sha(args.manifest),
             "spec_sha256": sha(manifest["spec_path"]), "executions_sha256": sha(log_path),
             "results": results, "native_execution": False,
             "progress_scope": "enumerated rank obligations plus stated weak-fairness argument; not a native liveness proof"}
    (output/"RESULTS.json").write_text(json.dumps(final, indent=1, sort_keys=True)+"\n")


def r3_run(spec, route, mutant):
    """One graph run plus the static r3 assertions, with wall-clock runtime."""
    began = time.monotonic()
    result = explore(spec, route, mutant)
    static = r3_static(r3_s1_auth_domain(spec, route), "" if mutant == "healthy" else mutant)
    result["r3_static"] = static
    failed = [x["assertion"] for x in static if not x["holds"]]
    if result["status"] == "exhausted" and failed:
        result.update(status="counterexample", assertion=failed[0], trace=[])
    result["runtime_seconds"] = time.monotonic()-began
    return result


def r3_suite(args, manifest, spec):
    """Healthy routes, every retained mutant and every r3 fault switch, each in
    its own isolated interpreter; retained execution log plus RESULTS_R3.json."""
    output = Path(args.output).resolve()
    base = Path(args.manifest).resolve().parent
    if not output.is_relative_to(base):
        raise ValueError("output must remain inside the admitted evidence increment")
    output.mkdir(exist_ok=False)
    log_path = output/"EXECUTIONS.jsonl"
    cases = [(route, "healthy", None, "healthy") for route in spec["healthy_routes"]]
    cases += [(m["route"], m["name"], m["required_assertion"], "retained_mutant") for m in spec["mutants"]]
    for route in spec["healthy_routes"]:
        cases += [(route, f, a, "r3_fault") for f, a in sorted(r3_faults(spec, route).items())]
    results = []
    with log_path.open("x") as log:
        for route, mutant, required, kind in cases:
            argv = [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                    "--manifest", str(Path(args.manifest).resolve()),
                    "--route", route, "--mutant", mutant, "--r3"]
            run = subprocess.run(argv, cwd=base, capture_output=True, text=True)
            log.write(json.dumps({"argv": argv[3:], "exit": run.returncode, "stdout": run.stdout,
                                  "stderr": run.stderr}, sort_keys=True)+"\n")
            log.flush()
            result = json.loads(run.stdout)["result"]
            static_failed = sorted(x["assertion"] for x in result["r3_static"] if not x["holds"])
            item = {"route": route, "mode": mutant, "kind": kind, "exit": run.returncode,
                    "status": result["status"], "states_seen": result["states_seen"],
                    "edges_examined": result["edges_examined"],
                    "runtime_seconds": round(result["runtime_seconds"], 3),
                    "static_failed": static_failed}
            if kind == "healthy":
                ok = (run.returncode == 0 and result["status"] == "exhausted" and not static_failed
                      and result["state_set_sha256"] == RETAINED_HEALTHY_STATE_SETS[route])
                item.update(state_set_sha256=result["state_set_sha256"],
                            state_set_equals_retained=result["state_set_sha256"] == RETAINED_HEALTHY_STATE_SETS[route],
                            case_coverage=result["case_coverage"],
                            policy_control_count=len(result["policy_controls"]))
            else:
                ok = run.returncode == 1 and result["status"] == "counterexample" and result["assertion"] == required
                if ok:
                    item.update(replay(spec, route, mutant, result))
                    item["trace_length"] = len(result["trace"])
                    item["trace_events"] = [step["event"] for step in result["trace"]]
                    # Whether a retained (pre-r3) safety property also flags the witness.
                    item["retained_property_at_witness"] = safety(
                        decode_state(result["trace"][-1]["after"]), route) if result["trace"] else None
                if mutant == R3_KEY_FAULT:
                    ok = ok and static_failed == ["r3_key_authenticated_only"]
                elif mutant in R3_PROOF_FAULTS:
                    ok = ok and static_failed == ["r3_proof_admission_table"]
                item.update(required_assertion=required, assertion=result.get("assertion"))
            item["as_expected"] = ok
            results.append(item)
            print(json.dumps(item, sort_keys=True), flush=True)
            if not ok:
                raise ValueError("unexpected outcome; retained execution: " + str(log_path))
    final = {"scope": "SP2-17 S1 r3 executable defensive cases; analysis only, no native execution",
             "bounds": spec["bounds"], "r3_bounds": {"authority_set_size_max": R3_NMAX,
             "threshold_rules_per_size_vector": len(r3_rules()), "unbound_variants": len(R3_UNBOUND_VARIANTS)},
             "checker_sha256": sha(__file__), "manifest_sha256": sha(args.manifest),
             "spec_sha256": sha(manifest["spec_path"]), "executions_sha256": sha(log_path),
             "results": results, "native_execution": False}
    (output/"RESULTS_R3.json").write_text(json.dumps(final, indent=1, sort_keys=True)+"\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--route", choices=("cross_shard", "same_shard"), default="cross_shard")
    parser.add_argument("--mutant", default="healthy")
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--suite", action="store_true")
    parser.add_argument("--output")
    parser.add_argument("--r3", action="store_true", help="single run with r3 static assertions")
    parser.add_argument("--r3-suite", action="store_true")
    args = parser.parse_args()
    manifest, spec = load_inputs(args.manifest)
    names = {x["name"] for x in spec["mutants"] if x["route"] == args.route} | {"healthy"}
    names |= set(r3_faults(spec, args.route))
    if args.mutant not in names:
        raise ValueError("mutant not declared for this route")
    if args.r3_suite:
        if not args.output:
            raise ValueError("suite requires output directory")
        r3_suite(args, manifest, spec)
        return 0
    if args.r3:
        result = r3_run(spec, args.route, args.mutant)
        print(json.dumps({"checker_sha256": sha(__file__), "manifest_sha256": sha(args.manifest),
                          "route": args.route, "mutant": args.mutant, "result": result}, sort_keys=True))
        return 1 if result["status"] == "counterexample" else (3 if result["status"] == "resource_cutoff" else 0)
    if args.suite:
        if not args.output:
            raise ValueError("suite requires output directory")
        suite(args, manifest, spec)
        return 0
    result = explore(spec, args.route, args.mutant, args.smoke)
    print(json.dumps({"checker_sha256": sha(__file__), "manifest_sha256": sha(args.manifest),
                      "route": args.route, "mutant": args.mutant, "result": result}, sort_keys=True))
    return 1 if result["status"] == "counterexample" else (3 if result["status"] == "resource_cutoff" else 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as error:
        print(json.dumps({"tool_error": str(error)}), file=sys.stderr)
        sys.exit(2)
