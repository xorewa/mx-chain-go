#!/usr/bin/env python3
"""S5 revision 3: retained S5 finite projections plus executable defensive cases.

Revision 3 copies the retained checker qualification/tools/sec05/
sp2_17_slice5_check.py (SHA-256 b680f120...0410, unchanged) and adds the
SP2-17 hostile adequacy review cases for S5 (review L150-164): C-2 hostile
authority certificates on intent and activation, including a self-authorised
certificate (Security Spec P01 L305); C-2 hostile canonical proofs, including
epoch-start metachain proofs (owner entry 242), at the bootstrap, readiness,
role and seal ACK consumers (model L17); C-1 re-presentation of the intent,
the role effect and the seal ACK with one unauthenticated field varied; and a
prior-generation seal ACK presented to a successor generation (Security Spec
P08 L316; Part A E.17.3). Every r3 input is refused in the healthy relation by
a real guard; each r3 fault switch removes one guard. One r3 ghost component
(extra consumptions) is appended to every state; it stays 0 in every healthy
run, so retained state counts are reproduced.

Offline finite SEC-05 projections. No native admission or runtime credit.

Transition code does not call the assertion oracle. The external expectations
are authored before this checker. All invalid variants remain in healthy runs.
"""
import argparse
import collections
import hashlib
import json
import pathlib
import subprocess
import sys
import time
from typing import NamedTuple


OPS = {
    'bootstrap': ('intent', 'withdraw', 'cancel', 'register', 'activate',
                  'authority_install', 'bootstrap_ack'),
    'barrier': ('anchor', 'initialize', 'ready', 'role', 'seal', 'seal_ack',
                'quiesce', 'metaquiet', 'open', 'open_delivery', 'setup_probe'),
    'classifier': ('register', 'commit', 'rollback', 'root_bad', 'root_restore',
                   'anchor_drop', 'anchor_restore', 'probe'),
    'domain': ('consume',),
}
VARIANTS = ('valid', 'foreignA', 'foreignB', 'zero', 'missing', 'noauth',
            'wrongpurpose', 'stale', 'nonfinal', 'abort', 'wrongplan',
            'wrongintent', 'corrupt', 'wrongfamily', 'wrongphase', 'wrongtarget',
            'wrongdeps', 'wrongshard', 'insufficient', 'missingstate')
# A4843–4888: (root integrity, required anchor, membership) -> dispatch.
# Independent full truth table; the transition below does not read this table.
PROBE_EXPECTED = {
    (0, 0, 0): 'deny', (0, 0, 1): 'deny',
    (0, 1, 0): 'deny', (0, 1, 1): 'deny',
    (1, 0, 0): 'deny', (1, 0, 1): 'deny',
    (1, 1, 0): 'ordinary', (1, 1, 1): 'regulated',
}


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


# --- S5-specific r3 cases --------------------------------------------------
R3_SELF_FAULT = 'r3_accept_self_authorised'
R3_GENERATION_FAULT = 'r3_accept_prior_generation_ack'
# Authority certificates (Part A L437, L1189, L5388; Security Spec P01 L305):
# intent and activation. The epoch-start case is a canonical-proof defect and
# is presented only at canonical-evidence consumers.
R3_AUTH_CASES = tuple(c for c in R3_PROOF_CASES if c != 'epoch_start_metachain_proof') + ('self_authorised',)
R3_AUTH_OPS = {'bootstrap': ('intent', 'activate')}
# Canonical-evidence consumers: "G3 ... and P13 ... apply before
# bootstrap/readiness/role/seal ACK use" (model L17); owner entry 242.
R3_EVIDENCE_OPS = {'bootstrap': ('bootstrap_ack',), 'barrier': ('ready', 'role', 'seal_ack')}
# C-1 consumable items (review L163): the intent, the role effect, the seal ACK.
R3_REPLAY_OPS = {'bootstrap': ('intent',), 'barrier': ('role', 'seal_ack')}
# Bound increase (review L164): seal ACK generations in the input alphabet go
# from 1 to 2. The current seal is generation 2; generation-1 ACKs are present
# only as captured inputs, because S5 has no operation creating a successor
# seal (setup-seal composition stays with SP2-37, model L13).
R3_CURRENT_SEAL_GENERATION = 2
R3_PRIOR_SEAL_GENERATION = 1
R3_EDGE_NAMES = {'r3_proof': 'r3_proof_refused_unchanged',
                 'r3_replay': 'r3_replay_refused_unchanged',
                 'r3_generation': 'r3_generation_refused_unchanged'}


def r3_scoped(fault, op):
    """Fault 'X@op' removes guard X only at consumer op; plain 'X' everywhere."""
    base, _, scope = fault.partition('@')
    return base if not scope or scope == op else ''


def r3_scoped_faults(model):
    """Per-consumer variants, so each consumer's guard sensitivity is shown."""
    out = {}
    for base, name in r3_model_faults(model).items():
        out[base] = name
        if base == R3_KEY_FAULT:
            ops = R3_REPLAY_OPS.get(model, ())
        elif base == R3_GENERATION_FAULT:
            ops = ()
        else:
            ops = tuple(op for op in R3_AUTH_OPS.get(model, ())
                        if base in (R3_SELF_FAULT,) or R3_PROOF_FAULTS.get(base) in R3_AUTH_CASES)
            ops += tuple(op for op in R3_EVIDENCE_OPS.get(model, ()) if base != R3_SELF_FAULT)
        for op in ops:
            out[base + '@' + op] = name
    return out


def r3_model_faults(model):
    if model == 'bootstrap':
        faults = {f: 'r3_proof_refused_unchanged' for f, c in R3_PROOF_FAULTS.items()}
        faults[R3_SELF_FAULT] = 'r3_proof_refused_unchanged'
    elif model == 'barrier':
        faults = {f: 'r3_proof_refused_unchanged' for f in R3_PROOF_FAULTS}
        faults[R3_GENERATION_FAULT] = 'r3_generation_refused_unchanged'
    else:
        return {}
    faults[R3_KEY_FAULT] = 'r3_replay_refused_unchanged'
    return faults


def r3_authorised(cert, required_set, fault=''):
    """Authority admission: the certificate must come from the required
    independent authority set, never the requester's own key set."""
    if not required_set and fault != R3_SELF_FAULT:
        return False
    return r3_admit(cert, fault)


def r3_self_specimens():
    # The requester's own set, fully and validly signed, at every (n, rule).
    for n in range(1, R3_NMAX+1):
        for rule in r3_rules():
            yield r3_specimens(n, rule)['valid_full_set']


def r3_case_accepted(case, fault):
    if case == 'self_authorised':
        key = ('self_authorised', fault)
        if key not in _R3_CACHE:
            _R3_CACHE[key] = any(r3_authorised(c, False, fault) for c in r3_self_specimens())
        return _R3_CACHE[key]
    return r3_proof_accepted(case, fault)


def r3_self_table(fault=''):
    specimens = list(r3_self_specimens())
    admitted = sum(r3_authorised(c, False, fault) for c in specimens)
    controls = sum(r3_authorised(c, True, fault) for c in specimens)
    return {'assertion': 'r3_self_authorisation_table', 'holds': admitted == 0 and controls == len(specimens),
            'specimens': len(specimens), 'self_authorised_admitted': admitted,
            'required_set_controls_admitted': controls}


def r3_events(model, legs):
    for op in R3_AUTH_OPS.get(model, ()):
        for case in R3_AUTH_CASES:
            yield 'r3_proof', op, 0, case
    for op in R3_EVIDENCE_OPS.get(model, ()):
        for leg in range(legs if model == 'barrier' else 1):
            for case in R3_PROOF_CASES:
                yield 'r3_proof', op, leg, case
    for op in R3_REPLAY_OPS.get(model, ()):
        for leg in range(legs if model == 'barrier' else 1):
            yield 'r3_replay', op, leg, 'varied'
    if model == 'barrier':
        for leg in range(legs):
            yield 'r3_generation', 'seal_ack', leg, 'generation%d' % R3_PRIOR_SEAL_GENERATION


def r3_consumed(model, state, op, leg, selected):
    """Has the canonical copy (unbound variant 0) of this item been consumed?"""
    if model == 'bootstrap' and op == 'intent':
        return state[0] != 0
    if model == 'barrier' and op == 'role':
        return state[4] == 1 and leg == selected
    if model == 'barrier' and op == 'seal_ack':
        return state[leg] >= 3
    return False


def r3_transition(model, state, event, legs, selected, fault, plan, width):
    kind, op, leg, case = event
    fault = r3_scoped(fault, op)
    accepted_as = None
    if kind == 'r3_proof':
        if r3_case_accepted(case, fault):
            accepted_as = op
    elif kind == 'r3_generation':
        ack_generation = R3_PRIOR_SEAL_GENERATION
        if ack_generation == R3_CURRENT_SEAL_GENERATION or fault == R3_GENERATION_FAULT:
            accepted_as = op
    elif kind == 'r3_replay':
        if r3_consumed(model, state, op, leg, selected) and not r3_replay_refused((op, leg), (0,), fault):
            s = list(state)
            s[width] = min(s[width]+1, 2)       # a second consumption of one identity
            if model == 'bootstrap' and s[0] in (2, 3):
                s[0] = 1                         # terminal intent reopened
            return tuple(s)
        return state
    if accepted_as is None:
        return state
    # A wrongly admitted input acts as the valid input of that operation.
    after, _ = transition(model, state, (accepted_as, 0, leg, 'valid'), legs, selected, '', plan)
    return after


def r3_auth_domain(model, legs):
    return [(op, leg) for op in R3_REPLAY_OPS.get(model, ())
            for leg in range(legs if model == 'barrier' else 1)]


def r3_static_s5(model, legs, fault=''):
    fault = fault.partition('@')[0]
    return r3_static(r3_auth_domain(model, legs), fault) + [r3_self_table(fault)]


def r3_replay_trace(args, spec, trace):
    """Re-execute a counterexample trace under the faulty relation and check
    that the healthy relation leaves the final step's prestate unchanged."""
    model, legs = args.model, args.legs
    width = len(spec[model]['fields'])
    state = tuple(spec[model]['initial']) + (0,)
    for i, step in enumerate(trace):
        event, before, nxt = tuple(step['event']), tuple(step['state']), tuple(step['next'])
        if before != state:
            raise ValueError('counterexample discontinuity')
        def run(fault):
            if event[0].startswith('r3_'):
                return r3_transition(model, state, event, legs, args.foreign_leg, fault, args.plan, width)
            return transition(model, state, event, legs, args.foreign_leg, fault, args.plan)[0]
        if run(args.fault) != nxt:
            raise ValueError('counterexample edge not reproducible')
        healthy = run('')
        if i == len(trace)-1:
            if healthy != before:
                raise ValueError('healthy control does not refuse the final step')
        elif healthy != nxt:
            raise ValueError('healthy prefix differs')
        state = nxt
    return {'mutant_trace_reproduced': True, 'healthy_control_diverges_at': len(trace)-1}


def transition(model, state, event, legs, selected, fault, plan='burn-and-retire'):
    op, actor, leg, variant = event
    s = list(state)
    result = 'unchanged'
    if fault == 'stall_' + op and variant == 'valid':
        return state, result
    valid = variant == 'valid' or fault == 'accept_invalid_' + op
    # Wrong-plan activation retains every other valid prerequisite. Compare
    # actual symbolic values against stored immutable intent, not an invalid bit.
    if model == 'bootstrap' and op == 'activate' and variant == 'wrongplan':
        valid = True
    if not valid:
        return state, result
    if model == 'bootstrap':
        intent, withdrawn, token, registry, deny, assoc, slots, active, ceb, lrc, gas, supply = state[:12]
        if op == 'intent' and intent == 0 and not withdrawn:
            s[0] = 1
            s[17] = 1 if plan == 'burn-and-retire' else 2
        elif op == 'withdraw' and not withdrawn:
            s[1] = 1
        elif op == 'cancel' and intent == 1:
            s[0] = 3
        elif op == 'register' and intent == 1 and not withdrawn:
            s[0], s[2], s[3], s[4], s[5], s[6], s[11] = 2, 1, 1, 1, 1, 1, 0
            s[14:17] = [0, 0, 1]
            if fault == 'registration_partial':
                s[3] = 0
            if fault == 'registration_nonzero':
                s[11] = 1
            if fault == 'registration_global_burn':
                s[14] = 1
        elif op == 'activate' and intent == 2 and not withdrawn and token and registry and deny and assoc and not active and ((s[12] and s[13]) or fault == 'activation_skip_readiness'):
            supplied_plan = 1 if plan == 'burn-and-retire' else 2
            if variant == 'wrongplan':
                supplied_plan = 3 - supplied_plan
            if supplied_plan == s[17] or fault == 'activation_plan_substitution':
                s[7:11] = [1, 1, 1, 1]
        elif op == 'authority_install' and intent == 2:
            s[12] = 1
        elif op == 'bootstrap_ack' and intent == 2 and s[12]:
            s[13] = 1
    elif model == 'barrier':
        local = state[leg]
        if op == 'anchor':
            s[3] |= 1 << leg
        elif op == 'initialize' and local == 0 and s[3] & (1 << leg):
            s[leg] = 1
        elif op == 'ready' and (local == 1 or fault == 'ready_missing_is_zero'):
            s[leg] = 2
        elif op == 'role' and leg == selected and (local == 2 or fault == 'role_skip_local') and not s[5] and not s[4]:
            s[4] = 1
        elif op == 'seal' and s[4] and not s[5] and (min(s[:legs]) >= 2 or fault == 'seal_skip_remote'):
            s[5] = 1
        elif op == 'seal_ack' and s[5] and local == 2:
            s[leg] = 3
        elif op == 'quiesce' and local == 3:
            s[leg] = 4
        elif op == 'metaquiet' and s[5]:
            s[6] = 1
        elif op == 'open' and s[5] and s[6] and not s[7] and (min(s[:legs]) >= 4 or fault == 'open_skip_quiescence'):
            s[7] = 1
        elif op == 'open_delivery' and s[7] and local == 4:
            s[leg] = 5
        elif op == 'setup_probe':
            result = 'allow' if local == 2 and not s[5] else 'deny'
            if fault == 'probe_allow_after_open' and s[7] and local >= 4:
                result = 'allow'
    elif model == 'classifier':
        if op == 'register' and s[2] and s[3]:
            s[1] = 1
        elif op == 'commit' and s[2] and s[3]:
            s[0], s[1] = s[0] | s[1], 0
        elif op == 'rollback':
            s[1] = 0
        elif op == 'root_bad':
            s[2] = 0
        elif op == 'root_restore':
            s[2] = 1
        elif op == 'anchor_drop':
            s[3] = 0
        elif op == 'anchor_restore':
            s[3] = 1
        elif op == 'probe':
            if not s[2] or not s[3]:
                result = 'deny'
            elif s[0] or s[1]:
                result = 'regulated'
            else:
                result = 'ordinary'
            if fault == 'probe_ignore_overlay' and s[2] and s[3]:
                result = 'regulated' if s[0] else 'ordinary'
            if fault == 'probe_unavailable_as_ordinary' and (not s[2] or not s[3]):
                result = 'ordinary'
    else:
        s[0] = 1
    return tuple(s), result


def expected(spec, model, state, event, legs, selected, plan='burn-and-retire'):
    """Declarative postcondition interpreter. Never called by transitions."""
    op, actor, leg, variant = event
    if variant != 'valid':
        return state, 'unchanged'
    rule = spec[model]['ops'][op]
    names = spec[model]['fields']
    facts = dict(zip(names, state))
    if any(facts[k] != v for k, v in rule.get('eq', {}).items()):
        return state, 'unchanged'
    if 'local_eq' in rule and facts['local' + str(leg)] != rule['local_eq']:
        return state, 'unchanged'
    if rule.get('selected_leg') and leg != selected:
        return state, 'unchanged'
    if rule.get('anchor_bit') and not facts['anchor'] & (2 ** leg):
        return state, 'unchanged'
    if 'all_local_min' in rule and any(facts['local' + str(i)] < rule['all_local_min'] for i in range(legs)):
        return state, 'unchanged'
    if 'observation' in rule:
        if model == 'barrier':
            table = {(local, seal): 'allow' if (local, seal) == (2, 0) else 'deny'
                     for local in range(6) for seal in range(2)}
            return state, table[facts['local' + str(leg)], facts['seal']]
        membership = int(state[0] == 1 or state[1] == 1)
        return state, PROBE_EXPECTED[state[2], state[3], membership]
    changes = dict(rule.get('set', {}))
    # Independent source table: immutable explicit plan chosen before signing.
    if changes.get('intent_plan') == '$plan':
        changes['intent_plan'] = {'burn-and-retire': 1, 'preserve-and-close': 2}[plan]
    if 'local_set' in rule:
        changes['local' + str(leg)] = rule['local_set']
    if 'setbit' in rule:
        k = rule['setbit']
        changes[k] = facts[k] | (2 ** leg)
    if 'or_to' in rule:
        a, b = rule['or_to']
        changes[a] = int(facts[a] == 1 or facts[b] == 1)
    return tuple(changes.get(k, facts[k]) for k in names), 'unchanged'


def events(model, legs, foreign):
    # No state input: no hostile request is filtered on lifecycle/eligibility.
    for op in OPS[model]:
        for actor in range(2):
            for leg in range(legs):
                for v in VARIANTS:
                    # Declared bound: foreign cycle on one leg per run only.
                    if v.startswith('foreign') and leg != foreign:
                        continue
                    yield op, actor, leg, v


def inventory(model, legs):
    out = ['post_' + op for op in OPS[model]]
    if model in ('bootstrap', 'barrier'):
        out += [f'progress_actor{a}_leg{i}' for a in range(2) for i in range(legs)]
    return out


def path_to(node, parents):
    trace = []
    while parents[node] is not None:
        prev, event = parents[node]
        trace.append({'state': list(prev), 'event': list(event), 'next': list(node)})
        node = prev
    return list(reversed(trace))


def explore(args, spec):
    model, legs = args.model, args.legs
    width = len(spec[model]['fields'])
    initial = tuple(spec[model]['initial']) + (0,)   # r3 ghost: extra consumptions
    alphabet = list(events(model, legs, args.foreign_leg)) + list(r3_events(model, legs))
    parents = {initial: None}
    depths = {initial: 0}
    queue = collections.deque([initial])
    edges = []
    seen_inputs = collections.Counter()
    closed_depths = collections.Counter()
    expanded_depths = collections.Counter()
    started = time.monotonic()
    violation = None
    cutoff = None
    count_edges = 0
    r3_edges = 0
    r3_inputs = collections.Counter()
    while queue and not violation and cutoff is None:
        if time.monotonic() - started >= args.seconds:
            cutoff = 'seconds'
            break
        before = queue.popleft()
        # Progress requires obligations, not a pending flag produced by the SUT.
        if model == 'bootstrap' and (before[7] or before[0] == 3 or before[1]):
            closed_depths[depths[before]] += 1
        if model == 'barrier' and all(x == 5 for x in before[:legs]):
            closed_depths[depths[before]] += 1
        for event in alphabet:
            if time.monotonic() - started >= args.seconds:
                cutoff = 'seconds'
                queue.appendleft(before)
                break
            if event[0].startswith('r3_'):
                after = r3_transition(model, before, event, legs, args.foreign_leg, args.fault, args.plan, width)
                r3_edges += 1
                r3_inputs[':'.join(map(str, event))] += 1
                # Independent postcondition: a refused hostile r3 input leaves
                # the whole state, ghost included, equal to its prestate.
                if after != before:
                    violation = {'assertion': R3_EDGE_NAMES[event[0]], 'trace': path_to(before, parents),
                                 'before': before, 'event': event, 'after': after,
                                 'observed': 'changed', 'expected': [before, 'unchanged']}
                    break
                continue
            after, observed = transition(model, before, event, legs, args.foreign_leg, args.fault, args.plan)
            count_edges += 1
            seen_inputs[event[0] + ':' + event[3]] += 1
            name = 'post_' + event[0]
            if not args.only or args.only == name:
                wanted = expected(spec, model, before, event, legs, args.foreign_leg, args.plan)
                # Retained oracle over the retained fields; retained operations
                # must also leave the r3 ghost component unchanged.
                if (after[:width], observed) != (tuple(wanted[0][:width]), wanted[1]) or after[width:] != before[width:]:
                    violation = {'assertion': name, 'trace': path_to(before, parents),
                                 'before': before, 'event': event, 'after': after,
                                 'observed': observed, 'expected': wanted}
                    break
            if after != before:
                edges.append((before, after, event[1], event[0]))
            if after not in parents:
                if len(parents) >= args.max_states:
                    cutoff = 'states'
                    queue.appendleft(before)
                    break
                parents[after] = before, event
                depths[after] = depths[before] + 1
                queue.append(after)
        else:
            expanded_depths[depths[before]] += 1
    progress = []
    if not violation and cutoff is None and model in ('bootstrap', 'barrier'):
        for actor in range(2):
            for leg in range(legs):
                name = f'progress_actor{actor}_leg{leg}'
                if args.only and args.only != name:
                    continue
                if model == 'bootstrap':
                    viable = {s for s in parents if not s[1] and s[0] != 3}
                    goals = {s for s in viable if s[7] == 1}
                else:
                    viable = set(parents)
                    goals = {s for s in viable if s[leg] == 5}
                reverse = collections.defaultdict(set)
                for a, b, who, op in edges:
                    # Productive fair continuation cannot manufacture future
                    # withdrawal/cancellation as a substitute for progress.
                    if who == actor and op not in ('withdraw', 'cancel') and a in viable and b in viable:
                        reverse[b].add(a)
                reachable = set(goals)
                pending = list(goals)
                while pending:
                    for pred in reverse[pending.pop()]:
                        if pred not in reachable:
                            reachable.add(pred)
                            pending.append(pred)
                missing = viable - reachable
                progress.append({'assertion': name, 'viable': len(viable),
                                 'goal_states': len(goals), 'cannot_reach': len(missing)})
                if missing and violation is None:
                    witness = min(missing, key=lambda s: (depths[s], s))
                    violation = {'assertion': name, 'trace': path_to(witness, parents),
                                 'state': witness, 'reason': 'no productive continuation for this actor/leg within the finite relation'}
    return {
        'status': 'incomplete' if cutoff else 'counterexample' if violation else 'exhausted',
        'model': model, 'plan': args.plan, 'domain_locus': args.locus,
        'legs': legs, 'actors': 2, 'foreign_leg': args.foreign_leg,
        'bounds': {'seconds': args.seconds, 'max_states': args.max_states},
        'fault': args.fault, 'only': args.only, 'states': len(parents),
        'edges': count_edges, 'r3_edges': r3_edges,
        'r3_input_counts': dict(r3_inputs), 'frontier': len(queue),
        'max_discovered_depth': max(depths.values()),
        'fully_expanded_depths': dict(sorted(expanded_depths.items())),
        'closed_state_depths': dict(sorted(closed_depths.items())),
        'cutoff': cutoff, 'violation': violation, 'progress': progress,
        'input_counts': dict(seen_inputs), 'elapsed_seconds': time.monotonic() - started,
        'assertions': inventory(model, legs),
        'limitations': 'decoded finite predicates; no actual token family, certificate, codec, native role/account/route, journal, transport, partial restart, consensus or runtime proof',
    }


def config_label(model, legs, foreign, plan, locus):
    label = f'{model}/legs{legs}/foreign{foreign}/{plan}'
    return label + f'/locus{locus}' if model == 'domain' else label


def sha_file(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def r3_suite(args):
    """Re-run every retained command (RUNS.jsonl) on this checker and every
    r3 fault case of the hash-pinned r3 manifest, each in its own isolated
    interpreter; write EXECUTIONS.jsonl and RESULTS_R3.json."""
    manifest_path = pathlib.Path(args.r3_manifest).resolve(strict=True)
    manifest = json.loads(manifest_path.read_text())
    for entry in manifest['inputs']:
        if sha_file(entry['path']) != entry['sha256']:
            raise ValueError('input identity differs: ' + entry['path'])
    if sha_file(__file__) != manifest['checker_sha256']:
        raise ValueError('checker identity differs')
    output = pathlib.Path(args.output).resolve()
    if not output.is_relative_to(manifest_path.parent):
        raise ValueError('output must remain inside the r3 evidence folder')
    output.mkdir(exist_ok=False)
    expectations = manifest['expectations']
    cases = []
    for line in pathlib.Path(manifest['retained_runs']['path']).read_text().splitlines():
        record = json.loads(line)
        argv = record['argv'][4:]
        retained = json.loads(record['stdout'])
        kind = 'healthy' if record['exit'] == 0 else 'retained_mutant'
        cases.append((argv, kind, retained, None, None))
    for case in manifest['r3_cases']:
        argv = ['--expectations', expectations['path'], '--expectations-sha256', expectations['sha256'],
                '--model', case['model'], '--legs', str(case['legs']), '--foreign-leg', '0',
                '--plan', case['plan'], '--locus', '1', '--seconds', '120', '--max-states', '250000',
                '--fault', case['fault']]
        cases.append((argv, 'r3_fault', None, case['required_assertion'], case['expected_static_failed']))
    results = []
    began = time.monotonic()
    with (output/'EXECUTIONS.jsonl').open('x') as log:
        for argv, kind, retained, required, static_expected in cases:
            full = [sys.executable, '-I', '-B', str(pathlib.Path(__file__).resolve())] + argv + ['--r3-static']
            run = subprocess.run(full, capture_output=True, text=True)
            log.write(json.dumps({'argv': full[3:], 'exit': run.returncode, 'stdout': run.stdout,
                                  'stderr': run.stderr}, sort_keys=True)+'\n')
            log.flush()
            out = json.loads(run.stdout)
            vio = out['violation'] or {}
            static_failed = sorted(x['assertion'] for x in out['r3_static'] if not x['holds'])
            item = {'route': config_label(out['model'], out['legs'], out['foreign_leg'], out['plan'], out['domain_locus']),
                    'mode': out['fault'] or 'healthy', 'only': out['only'], 'kind': kind, 'exit': run.returncode,
                    'status': out['status'], 'assertion': vio.get('assertion'), 'states_seen': out['states'],
                    'edges_examined': out['edges'] + out['r3_edges'], 'edges_retained_alphabet': out['edges'],
                    'r3_edges': out['r3_edges'], 'runtime_seconds': round(out['elapsed_seconds'], 3),
                    'static_failed': static_failed, 'retained_property_at_witness': None}
            if kind in ('healthy', 'retained_mutant'):
                rvio = retained['violation'] or {}
                same = (retained['status'] == out['status'] and retained['states'] == out['states'] and
                        retained['edges'] == out['edges'] and rvio.get('assertion') == vio.get('assertion'))
                item['retained_reproduction'] = same
                item['required_assertion'] = rvio.get('assertion')
                expected_exit = 0 if kind == 'healthy' else 1
                ok = same and run.returncode == expected_exit and not static_failed
                if kind == 'healthy':
                    ok = ok and sum(out['r3_input_counts'].values()) == out['r3_edges']
            else:
                item['required_assertion'] = required
                ok = (run.returncode == 1 and out['status'] == 'counterexample' and
                      vio.get('assertion') == required and static_failed == static_expected)
                if ok:
                    ns = argparse.Namespace(model=out['model'], legs=out['legs'], foreign_leg=out['foreign_leg'],
                                            plan=out['plan'], fault=out['fault'])
                    spec = json.loads(pathlib.Path(expectations['path']).read_bytes())
                    trace = vio['trace'] + [{'state': list(vio['before']), 'event': list(vio['event']),
                                             'next': list(vio['after'])}]
                    item.update(r3_replay_trace(ns, spec, trace))
                    item['trace_length'] = len(trace)
                    item['trace_events'] = [':'.join(map(str, t['event'])) for t in trace]
            item['as_expected'] = ok
            results.append(item)
            print(json.dumps(item, sort_keys=True), flush=True)
            if not ok:
                raise ValueError('unexpected outcome; retained execution: ' + str(output/'EXECUTIONS.jsonl'))
    final = {'scope': 'SP2-17 S5 r3 executable defensive cases; analysis only, no native execution',
             'r3_bounds': {'authority_set_size_max': R3_NMAX, 'threshold_rules_per_size_vector': len(r3_rules()),
                           'unbound_variants': len(R3_UNBOUND_VARIANTS),
                           'seal_ack_generations_in_alphabet': [R3_PRIOR_SEAL_GENERATION, R3_CURRENT_SEAL_GENERATION]},
             'checker_sha256': sha_file(__file__), 'manifest_sha256': sha_file(manifest_path),
             'expectations_sha256': expectations['sha256'],
             'executions_sha256': sha_file(output/'EXECUTIONS.jsonl'),
             'suite_wall_seconds': round(time.monotonic()-began, 3),
             'results': results, 'native_execution': False}
    (output/'RESULTS_R3.json').write_text(json.dumps(final, indent=1, sort_keys=True)+'\n')
    return 0


def main():
    if '--r3-suite' in sys.argv:
        q = argparse.ArgumentParser()
        q.add_argument('--r3-suite', action='store_true')
        q.add_argument('--r3-manifest', required=True)
        q.add_argument('--output', required=True)
        return r3_suite(q.parse_args())
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--expectations', required=True)
    p.add_argument('--expectations-sha256', required=True)
    p.add_argument('--model', choices=OPS, required=True)
    p.add_argument('--legs', type=int, choices=(1, 2, 3), default=1)
    p.add_argument('--foreign-leg', type=int, default=0)
    p.add_argument('--plan', choices=('burn-and-retire', 'preserve-and-close'), default='burn-and-retire')
    p.add_argument('--locus', type=int, choices=range(1, 12), default=1)
    p.add_argument('--seconds', type=float, default=120)
    p.add_argument('--max-states', type=int, default=250000)
    p.add_argument('--fault', default='')
    p.add_argument('--only', default='')
    p.add_argument('--r3-static', action='store_true', help='also evaluate the static r3 assertions')
    args = p.parse_args()
    cap = 900 if args.model == 'barrier' and args.legs == 3 and not args.fault else 120
    if not 0 < args.seconds <= cap or not 1 <= args.max_states <= 250000:
        p.error('owner bounds: 120 s / 250000 states; 900 s only for three-leg healthy barrier graphs')
    if not 0 <= args.foreign_leg < args.legs:
        p.error('foreign leg outside declared graph')
    if args.model != 'barrier' and args.legs != 1:
        p.error('only barrier graphs have multiple execution loci')
    if args.only and args.only not in inventory(args.model, args.legs):
        p.error('unknown assertion')
    faults = {'accept_invalid_' + op for op in OPS[args.model]} | {'stall_' + op for op in OPS[args.model]}
    if args.model == 'classifier':
        faults |= {'probe_ignore_overlay', 'probe_unavailable_as_ordinary'}
    if args.model == 'barrier':
        faults |= {'probe_allow_after_open', 'ready_missing_is_zero', 'role_skip_local',
                   'seal_skip_remote', 'open_skip_quiescence'}
    if args.model == 'bootstrap':
        faults |= {'registration_partial', 'registration_nonzero',
                   'registration_global_burn', 'activation_skip_readiness',
                   'activation_plan_substitution'}
    faults |= set(r3_scoped_faults(args.model))
    if args.fault and args.fault not in faults:
        p.error('unknown executable fault')
    path = pathlib.Path(args.expectations)
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != args.expectations_sha256:
        p.error('expectations identity changed')
    spec = json.loads(raw)
    if tuple(spec['variants']) != VARIANTS or tuple(spec[args.model]['ops']) != OPS[args.model]:
        p.error('expectation/transition alphabets disagree')
    result = explore(args, spec)
    result['r3_static'] = r3_static_s5(args.model, args.legs, args.fault) if args.r3_static else []
    failed = [x['assertion'] for x in result['r3_static'] if not x['holds']]
    if result['status'] == 'exhausted' and failed:
        result['status'] = 'counterexample'
        result['violation'] = {'assertion': failed[0], 'trace': [], 'reason': 'static r3 assertion'}
    result['checker_sha256'] = hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()
    result['expectations_sha256'] = hashlib.sha256(raw).hexdigest()
    print(json.dumps(result, sort_keys=True))
    return 2 if result['status'] == 'incomplete' else 1 if result['status'] == 'counterexample' else 0


if __name__ == '__main__':
    raise SystemExit(main())
