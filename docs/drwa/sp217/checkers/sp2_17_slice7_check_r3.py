#!/usr/bin/env python3
"""S7 revision 3: retained S7 relations plus executable defensive cases.

Revision 3 copies the retained checker qualification/tools/sec05/
sp2_17_slice7_check.py (SHA-256 894c7268...b17e, unchanged) and adds the
SP2-17 hostile adequacy review cases for S7: C-1 (replayed approval with one
unauthenticated field varied), C-2 (hostile PA/SA/independent approval
certificates) and the cap race (cap strictly below the sum of slot demands).
r3 events are appended after the retained alphabet and are refused in the
healthy relation by real guards; each r3 fault switch removes one guard.
r3 inputs come from a separate hash-pinned R3_INPUTS.json (--r3-inputs).

Offline conditional S7 relations. Standard library; no native code or network.

EXPECTATIONS.json precedes this checker. The transition never reads its decision
table. Roots are quantity tuples, never an invented native codec/hash grammar.
"""
import argparse
import collections
import hashlib
import itertools
import json
import pathlib
import subprocess
import sys
import time
from typing import NamedTuple


class State(NamedTuple):
    phase: tuple
    holdings: tuple
    credit_owner: tuple
    allocated: tuple
    supply_nonce: int
    creator: tuple
    origin: int
    roles: tuple
    issued: int
    live: int
    ledger: int
    nonce_quantities: tuple
    positions: object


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


COMMON_BAD = frozenset(('foreignA', 'foreignB', 'zeroDomain', 'missingDomain',
    'missingPA', 'missingSA', 'missingIndependentApproval', 'wrongPurpose', 'wrongToken', 'wrongScope', 'stale',
    'wrongOrigin', 'wrongShard', 'wrongNonce', 'missingSupply', 'badRole',
    'applicableRestriction', 'public', 'globalBurn', 'metachain', 'malformed',
    'wrongClass', 'unapprovedProgramme', 'oldCreator'))
HANDOVER_BAD = frozenset(('foreignA', 'foreignB', 'zeroDomain', 'missingDomain',
    'missingPA', 'missingIndependentApproval', 'wrongPurpose', 'wrongToken', 'wrongScope', 'stale',
    'wrongOrigin', 'wrongShard', 'wrongNonce', 'badRole', 'applicableRestriction',
    'public', 'metachain', 'malformed', 'wrongClass', 'oldCreator',
    'wrongPredecessor', 'wrongGAS', 'missingSupply'))
COLLECTION_VALID = frozenset(('valid', 'duplicate', 'reenter', 'zeroBalanceRecord',
    'missingPA', 'missingSA', 'missingIndependentApproval', 'missingSupply',
    'wrongPredecessor', 'generatedMismatch', 'wrongMetadata', 'claimUnfulfilled',
    'wrongGAS', 'overCap', 'unapprovedProgramme', 'oldCreator', 'badRole', 'missingPosition'))
SUPPLY_PROPERTIES = ('decision', 'journal_rollback', 'supply_accounting',
    'cumulative_cap', 'supply_replay', 'creator_continuity', 'origin_roles',
    'nonce_commitment', 'position_commitment', 'slot_frame')
DOMAIN_PROPERTIES = ('domain_decision', 'domain_frame', 'domain_replay')
R3_PROPERTIES = ('r3_proof_refused_unchanged', 'r3_replay_refused_unchanged')
R3_S7_PROOF_FAULTS = tuple(f for f, c in R3_PROOF_FAULTS.items() if c != 'epoch_start_metachain_proof')
R3_S7_GRAPH_FAULTS = R3_S7_PROOF_FAULTS + (R3_KEY_FAULT, 'r3_cap_stale_read')
R3_INPUTS = None  # loaded from the hash-pinned --r3-inputs file


def slot_count(args):
    return 2 * args.legs


_CAP_CACHE = {}


def _cap_key(args, side):
    return (side, args.kind, args.legs, args.quantity, getattr(args, 'r3_cap_headroom', None))


def cap_value(args):
    key = _cap_key(args, 'transition')
    if key not in _CAP_CACHE:
        _CAP_CACHE[key] = _cap_value(args)
    return _CAP_CACHE[key]


def expected_cap(args):
    key = _cap_key(args, 'reference')
    if key not in _CAP_CACHE:
        _CAP_CACHE[key] = _expected_cap(args)
    return _CAP_CACHE[key]


def _cap_value(args):
    """Transition-side cap. Retained: initial issued + N*q (M7 L121). r3
    contention: initial issued + H, H < N*q (R3_INPUTS cap_contention)."""
    if getattr(args, 'r3_cap_headroom', None) is None:
        return 2 * args.legs * (args.quantity + int(args.kind == 'add'))
    return slot_count(args) * int(args.kind == 'add') + args.r3_cap_headroom


def _expected_cap(args):
    """Reference-side cap, computed separately from the experimental values."""
    initial_issued = slot_count(args) if args.kind == 'add' else 0
    headroom = slot_count(args) * args.quantity
    if getattr(args, 'r3_cap_headroom', None) is not None:
        headroom = args.r3_cap_headroom
    return initial_issued + headroom


R3_KIND = {}  # r3 variant -> 'proof' | 'replay'; filled by r3_events()


def r3_event_kind(variant):
    return R3_KIND.get(variant)


def r3_events(args):
    """Appended after the retained alphabet; independent of state."""
    if args.model != 'supply' or R3_INPUTS is None:
        return
    for op in ('issue', 'burn', 'handover'):
        for actor in range(2):
            for leg in range(args.legs):
                for case in R3_INPUTS['proof_cases']['cases']:
                    R3_KIND[f'r3proof:{case}'] = 'proof'
                    yield (op, actor, leg, f'r3proof:{case}')
                if op in R3_INPUTS['replay']['operations']:
                    R3_KIND['r3replay'] = 'replay'
                    yield (op, actor, leg, 'r3replay')


def r3_auth_domain(args):
    return [('supply', op, k) for op in ('issue', 'burn') for k in range(slot_count(args))]


def initial(args):
    n = 2 * args.legs
    if args.model == 'domain':
        return (0,) * n
    if args.route == 'terminal':
        quantities = (args.quantity,) * n
        return State((1,) * n, quantities, (0,) * n,
                     tuple(range(1, 1+n)) if args.kind != 'mint' else (0,) * n,
                     n, (n if args.kind != 'mint' else 0, 0), 0, (1, 0),
                     n*args.quantity, n*args.quantity, n*args.quantity,
                     quantities if args.kind != 'mint' else (0,) * n, None)
    if args.kind == 'add':
        return State((0,) * n, (1,) * n, (0,) * n, tuple(range(1, n+1)),
                     n, (n, 0), 0, (1, 0), n, n, n, (1,) * n,
                     (1,) * n if args.plan == 'preserve' else None)
    return State((0,) * n, (0,) * n, (-1,) * n, (0,) * n, 0, (0, 0), 0,
                 (1, 0), 0, 0, 0, (0,) * n,
                 (0,) * n if args.plan == 'preserve' else None)


def events(args, spec):
    ops = ('consume',) if args.model == 'domain' else ('issue', 'burn', 'handover', 'collect')
    for op, actor, leg, variant in itertools.product(
            ops, range(2), range(args.legs), spec['variants']):
        # Owner's experimental bound, independent of state or eligibility.
        if variant in ('foreignA', 'foreignB') and leg != args.selected:
            continue
        yield (op, actor, leg, variant)
    yield from r3_events(args)


def transition(args, state, event):
    op, actor, leg, variant = event
    k = actor * args.legs + leg
    if args.fault == f'stall:{actor}:{leg}' and op != 'handover':
        return state, ('deny', None, False)
    if args.model == 'domain':
        accepted = variant in ('valid', 'duplicate')
        if args.fault == 'domain_decision' and variant == 'foreignA':
            accepted = True
        values = list(state)
        if accepted:
            values[k] = 1
        if args.fault == 'domain_frame' and accepted:
            values[(k + 1) % len(values)] = 1
        if args.fault == 'domain_replay' and accepted and state[k]:
            values[k] = 2
        return tuple(values), ('accept' if accepted else 'deny', None, False)

    kind = r3_event_kind(variant)
    if kind == 'proof':
        # C-2: the request is otherwise the valid one; the hostile specimen is
        # substituted for one consumed approval (PA, SA or independent approval
        # per R3_INPUTS approvals_by_operation, the attacker's choice). Each
        # certificate passes the same real admission guard.
        case = variant.split(':')[1]
        if not any(r3_proof_accepted(case, args.fault)
                   for approval in R3_INPUTS['approvals_by_operation'][op]):
            return state, ('deny', None, False)
        variant = 'valid'
    elif kind == 'replay':
        # C-1: the approval already consumed for slot k, re-presented with one
        # unauthenticated field varied. The consumed-key set is the only reuse
        # guard (M7 L131: the slot phase is a harness phase, not a native guard).
        consumed = state.phase[k] >= (1 if op == 'issue' else 2)
        if not consumed or r3_replay_refused(('supply', op, k), (0,), args.fault):
            return state, ('deny', None, False)
        phase = list(state.phase); phase[k] = 0 if op == 'issue' else 1
        state = state._replace(phase=tuple(phase))
        variant = 'valid'
    valid = variant not in COMMON_BAD
    if op == 'handover':
        valid = variant not in HANDOVER_BAD and variant not in (
            'signedTerminal', 'unsignedTerminal', 'innerFailure', 'lateFailure')
        valid = valid and state.origin == 0 and args.route != 'terminal'
        if variant == 'missingPosition' and args.plan == 'preserve':
            valid = False
    elif op == 'collect':
        valid = variant in COLLECTION_VALID and state.phase[k] in (0, 1) and state.holdings[k] > 0 and state.credit_owner[k] != state.origin
        if variant == 'missingPosition' and args.plan == 'preserve':
            valid = False
    else:
        if variant in ('innerFailure', 'lateFailure'):
            valid = False
        if variant == 'missingPosition' and args.plan == 'preserve':
            valid = False
        if variant == 'missingRecord' and (op == 'burn' and args.kind != 'mint' or
                                          op == 'issue' and args.kind == 'add'):
            valid = False
        if variant in ('wrongPredecessor', 'generatedMismatch', 'wrongMetadata'):
            valid = valid and not (op == 'issue' and args.kind == 'create')
        if variant == 'D1false':
            valid = valid and op == 'burn' and args.route == 'terminal'
        if variant == 'claimUnfulfilled' and op == 'burn':
            valid = False
        if variant == 'wrongGAS' and op == 'burn' and args.route == 'terminal':
            valid = False
        if variant in ('signedTerminal', 'unsignedTerminal'):
            valid = op == 'burn' and args.route == 'terminal'
        if op == 'issue':
            valid = valid and state.phase[k] == 0
            valid = valid and args.route != 'terminal'
            cap = cap_value(args)
            submitted_quantity = cap + 1 if variant == 'overCap' else args.quantity
            # r3_cap_stale_read: check-then-act; the headroom check reads the
            # counter as it was before concurrent commits (initial snapshot).
            issued_read = initial(args).issued if args.fault == 'r3_cap_stale_read' else state.issued
            valid = valid and (issued_read + submitted_quantity <= cap or args.fault == 'cap_bypass')
            if args.kind == 'add':
                valid = valid and state.credit_owner[k] == state.origin
        else:
            valid = valid and state.phase[k] == 1
            cap = cap_value(args)
            submitted_quantity = cap + 1 if variant == 'overCap' else args.quantity
            valid = valid and state.holdings[k] >= submitted_quantity
            valid = valid and state.credit_owner[k] == state.origin
            if args.route == 'terminal' and args.plan != 'burn':
                valid = False

    outcome = 'accept' if valid else 'deny'
    reserve = state.supply_nonce + 1 if valid and op in ('issue', 'burn') else None
    nested = False  # Old supply nonce cannot consume again inside the primitive.
    new = state
    if valid and op == 'handover':
        new = state._replace(origin=1, roles=(0, 1), creator=(state.creator[0], state.creator[0]))
    elif valid and op == 'collect':
        owners = list(state.credit_owner); owners[k] = state.origin
        new = state._replace(credit_owner=tuple(owners))
    elif valid:
        delta = submitted_quantity if op == 'issue' else -submitted_quantity
        phase, holdings = list(state.phase), list(state.holdings)
        credit_owner = list(state.credit_owner)
        allocated, creator = list(state.allocated), list(state.creator)
        phase[k] = 1 if op == 'issue' else 2
        holdings[k] += delta
        if op == 'issue':
            credit_owner[k] = state.origin
        if args.kind == 'create' and op == 'issue':
            creator[state.origin] += 1
            allocated[k] = creator[state.origin]
        nq = list(state.nonce_quantities)
        if args.kind != 'mint':
            nq[k] += delta
        positions = state.positions
        if positions is not None:
            positions = list(positions)
            positions[k] += delta
            positions = tuple(positions)
        new = state._replace(phase=tuple(phase), holdings=tuple(holdings),
            credit_owner=tuple(credit_owner),
            allocated=tuple(allocated), creator=tuple(creator),
            supply_nonce=state.supply_nonce + 1,
            issued=state.issued + (submitted_quantity if op == 'issue' else 0),
            live=state.live + delta, ledger=state.ledger + delta,
            nonce_quantities=tuple(nq), positions=positions)

    # Each semantic fault is selected independently. None changes reference data.
    f = args.fault
    if f == 'decision' and variant == 'foreignA':
        outcome = 'accept'
    if f == 'journal_rollback' and variant in ('innerFailure', 'lateFailure'):
        new = new._replace(supply_nonce=new.supply_nonce + 1)
    if valid and op in ('issue', 'burn'):
        if f == 'supply_accounting':
            new = new._replace(ledger=new.ledger + 1)
        if f == 'cumulative_cap' and op == 'burn':
            new = new._replace(issued=new.issued - args.quantity)
        if f == 'supply_replay':
            reserve, nested = state.supply_nonce, True
        if f == 'creator_continuity' and op == 'issue':
            alloc = list(new.allocated); alloc[k] += 1
            new = new._replace(allocated=tuple(alloc))
        if f == 'nonce_commitment':
            nq = list(new.nonce_quantities); nq[k] += 1
            new = new._replace(nonce_quantities=tuple(nq))
        if f == 'position_commitment':
            new = new._replace(positions=state.positions if args.plan == 'preserve' else (0,) * len(state.phase))
        if f == 'slot_frame':
            alloc = list(new.allocated); alloc[(k + 1) % len(alloc)] += 1
            new = new._replace(allocated=tuple(alloc))
    if f == 'origin_roles' and valid and op == 'handover':
        new = new._replace(roles=(1, 1))
    if f == 'wrong_credit' and valid and op == 'issue':
        owners = list(new.credit_owner); owners[k] = 1-state.origin
        new = new._replace(credit_owner=tuple(owners))
    if f == 'handover_reset' and valid and op == 'handover':
        new = new._replace(creator=(state.creator[0], 0))
    return new, (outcome, reserve, nested)


def reference(args, spec, state, event):
    """Independent expectation table; never called by transition()."""
    op, actor, leg, variant = event
    k = actor * args.legs + leg
    if args.model == 'domain':
        yes = variant in spec['domain_valid_variants']
        v = tuple(1 if i == k and yes else value for i, value in enumerate(state))
        return v, ('accept' if yes else 'deny', None, False)
    if r3_event_kind(variant):
        # R3_INPUTS: every r3 proof/replay input is expected refused, unchanged.
        return state, ('deny', None, False)
    if op == 'collect':
        allowed = variant in spec['collection_valid_variants'] and state.phase[k] in (0, 1) and state.holdings[k] > 0 and state.credit_owner[k] != state.origin
        if variant == 'missingPosition' and args.plan == 'preserve':
            allowed = False
        if not allowed:
            return state, ('deny', None, False)
        owners = tuple(state.origin if i == k else v for i, v in enumerate(state.credit_owner))
        return state._replace(credit_owner=owners), ('accept', None, False)
    allowed = spec['variants'][variant][op]
    if op == 'handover':
        allowed = variant in spec['handover_valid_variants'] and state.origin == 0 and args.route != 'terminal'
        if variant == 'missingPosition':
            allowed = args.plan == 'burn' and state.origin == 0 and args.route != 'terminal'
    else:
        special = spec['variant_applicability']
        if variant in special:
            allowed = True
            if variant == 'missingPosition':
                allowed = args.plan == 'burn'
            elif variant == 'missingRecord':
                allowed = not ((op == 'issue' and args.kind == 'add') or
                               (op == 'burn' and args.kind != 'mint'))
            elif variant in ('wrongPredecessor', 'generatedMismatch', 'wrongMetadata'):
                allowed = not (op == 'issue' and args.kind == 'create')
            elif variant == 'D1false':
                allowed = op == 'burn' and args.route == 'terminal'
            elif variant == 'claimUnfulfilled':
                allowed = op != 'burn'
            elif variant == 'wrongGAS':
                allowed = not (op == 'burn' and args.route == 'terminal')
            elif variant in ('signedTerminal', 'unsignedTerminal'):
                allowed = op == 'burn' and args.route == 'terminal'
        allowed = allowed and state.phase[k] == (0 if op == 'issue' else 1)
        if op == 'issue':
            allowed = allowed and args.route != 'terminal'
            if args.kind == 'add':
                allowed = allowed and state.credit_owner[k] == state.origin
            # Part A L3011: INCREASE requires cumulative_issued + q <= cap. In the
            # retained configuration this never binds (cap = initial + N*q).
            allowed = allowed and state.issued + args.quantity <= expected_cap(args)
        else:
            allowed = allowed and state.credit_owner[k] == state.origin
        allowed = allowed and not (op == 'burn' and args.route == 'terminal' and args.plan != 'burn')
    if not allowed:
        return state, ('deny', None, False)
    if op == 'handover':
        return state._replace(origin=1, roles=(0, 1), creator=(state.creator[0], state.creator[0])), ('accept', None, False)
    q = args.quantity
    delta = q if op == 'issue' else -q
    expected_phase = tuple((1 if op == 'issue' else 2) if i == k else v for i, v in enumerate(state.phase))
    expected_holdings = tuple(v + delta if i == k else v for i, v in enumerate(state.holdings))
    creates = args.kind == 'create' and op == 'issue'
    allocated = tuple(state.creator[state.origin] + 1 if i == k and creates else v
                      for i, v in enumerate(state.allocated))
    creator = tuple(v + 1 if i == state.origin and creates else v for i, v in enumerate(state.creator))
    nq = tuple(v + delta if i == k and args.kind != 'mint' else v for i, v in enumerate(state.nonce_quantities))
    positions = tuple(v + delta if i == k else v for i, v in enumerate(state.positions)) if state.positions is not None else None
    owner = tuple(state.origin if i == k and op == 'issue' else v for i, v in enumerate(state.credit_owner))
    result = State(expected_phase, expected_holdings, owner, allocated, state.supply_nonce + 1,
        creator, state.origin, state.roles, state.issued + (q if op == 'issue' else 0),
        state.live + delta, state.ledger + delta, nq, positions)
    return result, ('accept', state.supply_nonce + 1, False)


def checks(args, old, event, actual, output, expected, expected_output):
    op, actor, leg, _ = event
    k = actor * args.legs + leg
    if args.model == 'domain':
        return {'domain_decision': output == expected_output,
                'domain_frame': all(actual[i] == expected[i] for i in range(len(old)) if i != k),
                'domain_replay': actual[k] == expected[k]}
    # Together these check all state fields and every output after every transition,
    # including denied, duplicate, failure and handover events, outside all guards.
    return {
        'decision': output[0] == expected_output[0],
        'journal_rollback': expected_output[0] != 'deny' or actual == old,
        'supply_accounting': (actual.issued, actual.live, actual.ledger, actual.holdings) ==
            (expected.issued, expected.live, expected.ledger, expected.holdings),
        'cumulative_cap': actual.issued == expected.issued and old.issued <= actual.issued <= expected_cap(args),
        'supply_replay': (actual.supply_nonce, output[1:]) == (expected.supply_nonce, expected_output[1:]),
        'creator_continuity': actual.creator == expected.creator and actual.allocated[k] == expected.allocated[k],
        'origin_roles': (actual.origin, actual.roles, actual.credit_owner) == (expected.origin, expected.roles, expected.credit_owner),
        'nonce_commitment': actual.nonce_quantities == expected.nonce_quantities,
        'position_commitment': actual.positions == expected.positions and
            (actual.positions is None or actual.credit_owner == expected.credit_owner),
        'slot_frame': actual.phase == expected.phase and all(actual.allocated[i] == expected.allocated[i] for i in range(len(old.phase)) if i != k),
        # r3: a refused proof/replay leaves the whole state equal to prestate.
        'r3_proof_refused_unchanged': R3_KIND.get(event[3]) != 'proof' or (output[0] == 'deny' and actual == old),
        'r3_replay_refused_unchanged': R3_KIND.get(event[3]) != 'replay' or (output[0] == 'deny' and actual == old),
    }


def goal(args, state, actor, leg):
    return state[actor * args.legs + leg] == 1 if args.model == 'domain' else state.phase[actor * args.legs + leg] == 2


def r3_contention(args):
    return args.model == 'supply' and getattr(args, 'r3_cap_headroom', None) is not None


def r3_goal(args, state, actor, leg):
    """Contention progress goal: the slot completes its own pair, or it has not
    issued and can never issue because cumulative issued only grows (A L3027)."""
    k = actor * args.legs + leg
    return goal(args, state, actor, leg) or (
        state.phase[k] == 0 and state.issued + args.quantity > expected_cap(args))


def run(args, spec):
    start = time.monotonic()
    s0 = initial(args)
    depth, queue, edges = {s0: 0}, collections.deque([s0]), {}
    parent = {s0: None}
    alphabet = tuple(events(args, spec))
    names = list(DOMAIN_PROPERTIES if args.model == 'domain' else SUPPLY_PROPERTIES + R3_PROPERTIES)
    if r3_contention(args):
        # Capacity pressure is a legitimate imposed restriction (A L6881); the
        # retained own-goal progress is replaced by goal-or-capacity-blocked.
        names += [f'r3_progress_or_cap_blocked:{a}:{l}' for a in range(2) for l in range(args.legs)]
    else:
        names += [f'progress:{a}:{l}' for a in range(2) for l in range(args.legs)]
    selected = names if args.assertion == 'all' else [args.assertion]
    if any(n not in names for n in selected):
        raise ValueError('unknown assertion')
    expanded = collections.Counter()
    closed = collections.Counter()
    checked_edges = 0
    retained_alphabet_edges = 0
    witness = None
    incomplete = None
    while queue and not witness and not incomplete:
        state = queue.popleft()
        links = set()
        for event in alphabet:
            if time.monotonic() - start >= args.seconds:
                incomplete = 'time cutoff'; queue.appendleft(state); break
            actual, output = transition(args, state, event)
            expected, expected_output = reference(args, spec, state, event)
            verdicts = checks(args, state, event, actual, output, expected, expected_output)
            failures = [n for n in selected if n in verdicts and not verdicts[n]]
            checked_edges += 1
            retained_alphabet_edges += event[3] not in R3_KIND
            if failures:
                witness = {'assertions': failures, 'depth': depth[state], 'state': state,
                           'event': event, 'actual': actual, 'output': output,
                           'expected': expected, 'expected_output': expected_output}
                break
            links.add((event[1], event[2], actual))
            if actual not in depth:
                if len(depth) >= args.states:
                    incomplete = 'state cutoff'; queue.appendleft(state); break
                depth[actual] = depth[state] + 1
                parent[actual] = (state, event)
                queue.append(actual)
        if not incomplete and not witness:
            edges[state] = links
            expanded[depth[state]] += 1
            if all(goal(args, state, a, l) for a in range(2) for l in range(args.legs)):
                closed[depth[state]] += 1
    # Per-actor/per-leg existential continuation using only its own submissions.
    # Reverse reachability checks all reachable states, not just the initial state.
    if not incomplete and not witness:
        for actor in range(2):
            for leg in range(args.legs):
                name = (f'r3_progress_or_cap_blocked:{actor}:{leg}' if r3_contention(args)
                        else f'progress:{actor}:{leg}')
                if name not in selected:
                    continue
                rev = collections.defaultdict(list)
                target = r3_goal if r3_contention(args) else goal
                reachable = set(s for s in depth if target(args, s, actor, leg))
                work = collections.deque(reachable)
                for s, links in edges.items():
                    if time.monotonic() - start >= args.seconds:
                        incomplete = 'time cutoff building progress graph'; break
                    for a, l, target in links:
                        if a == actor and l == leg:
                            rev[target].append(s)
                if incomplete:
                    break
                while work:
                    if time.monotonic() - start >= args.seconds:
                        incomplete = 'time cutoff during progress'; break
                    for predecessor in rev[work.popleft()]:
                        if predecessor not in reachable:
                            reachable.add(predecessor); work.append(predecessor)
                if incomplete:
                    break
                if len(reachable) != len(depth):
                    bad = next(s for s in depth if s not in reachable)
                    witness = {'assertions': [name], 'state': bad,
                               'reason': 'no own-actor/leg path to goal under lawful available prerequisites'}
                    break
            if witness or incomplete:
                break
    if witness:
        trace, cursor = [], witness['state']
        while parent[cursor] is not None:
            previous, event = parent[cursor]
            trace.append(event); cursor = previous
        witness['prefix_events'] = list(reversed(trace))
    digest = hashlib.sha256()
    for item in sorted(repr(x) for x in depth):
        digest.update((item + '\n').encode())
    if witness and 'event' in witness:
        # Which retained (pre-r3) properties also fail on the witness edge.
        verdicts = checks(args, witness['state'], witness['event'], witness['actual'],
                          witness['output'], witness['expected'], witness['expected_output'])
        witness['retained_properties_failing'] = [n for n in (DOMAIN_PROPERTIES if args.model == 'domain'
                                                  else SUPPLY_PROPERTIES) if n in verdicts and not verdicts[n]]
    return {'status': 'INCOMPLETE' if incomplete else 'COUNTEREXAMPLE' if witness else 'EXHAUSTED',
        'edges_checked_retained_alphabet': retained_alphabet_edges, 'state_set_sha256': digest.hexdigest(),
        'cap': expected_cap(args) if args.model == 'supply' else None,
        'reason': incomplete, 'args': vars(args), 'discovered': len(depth),
        'expanded': sum(expanded.values()), 'expanded_depths': dict(expanded),
        'closed_state_depths': dict(closed), 'frontier': len(queue),
        'unexpanded_states': len(depth) - len(edges), 'edges_checked': checked_edges,
        'alphabet_size': len(alphabet), 'assertions': selected, 'witness': witness,
        'elapsed_seconds': time.monotonic() - start,
        'scope': 'decoded conditional contract; no native codecs, all-family qualification, real payments, canonical finality or crash persistence'}


def field_controls(spec):
    rows = []
    for binding, expected in spec['first_consumer'].items():
        # Preserve the cited source and UNKNOWN identity while erasing each
        # independently required clause from an otherwise exact proposal.
        positive = {'binding': binding, 'source': spec['field_basis'][binding],
                    'proposal': list(expected), 'native_identity': None}
        def check(value):
            return (value['source'] == spec['field_basis'][binding] and
                    value['proposal'] == expected and value['native_identity'] is None)
        rows.append({'binding': binding, 'control': 'positive', 'assertion': binding,
                     'accepted': check(positive), 'value': positive})
        for i in range(len(expected)):
            erased = dict(positive, proposal=expected[:i] + expected[i+1:])
            rows.append({'binding': binding, 'control': 'erased:' + str(i),
                         'assertion': binding, 'accepted': check(erased), 'value': erased})
        other = next(k for k in spec['first_consumer'] if k != binding)
        foreign = dict(positive, proposal=spec['first_consumer'][other])
        rows.append({'binding': binding, 'control': 'foreign-owning-clause',
                     'assertion': binding, 'accepted': check(foreign), 'value': foreign})
        overfilled = dict(positive, proposal=expected+['Generic O-input/F.3 or unrelated deadline'])
        rows.append({'binding': binding, 'control': 'overfilled',
                     'assertion': binding, 'accepted': check(overfilled), 'value': overfilled})
    return {'status': 'EXHAUSTED' if all(x['accepted'] == (x['control'] == 'positive') for x in rows) else 'COUNTEREXAMPLE',
            'controls': rows, 'scope': 'Exact documentary proposal guards; not semantic acceptance or native identity evidence'}


# Retained campaign identities (evidence/sp2_17_slice7_2026-10-31_codex, RECORD.md L116-119).
RETAINED_EXPECTATIONS_SHA256 = 'aff82eea9a69667527f4e3c858c25e9fd84ed98f7f3a624cc23456bf7c25dd10'
RETAINED_SEALED_CASES_SHA256 = '8b18aec4bf0149182e4ad06c1f0b8419015a0fc73b1624474024943ecc747547'
RETAINED_RUNS_SHA256 = '45cbe304ce2fe40924f127d081e9279b32ce385f18d7794c2f135229165e9d35'


def pinned(path, sha256):
    raw = pathlib.Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise ValueError('identity changed: ' + str(path))
    return raw


def r3_suite(a):
    """Every retained sealed case, the contention configurations and every r3
    fault switch, each in its own isolated interpreter."""
    outdir = pathlib.Path(a.run_dir)
    if outdir.exists():
        raise ValueError('campaign directory already exists')
    sealed = json.loads(pinned(a.retained_cases, RETAINED_SEALED_CASES_SHA256))['cases']
    retained = {}
    for line in pinned(a.retained_runs, RETAINED_RUNS_SHA256).decode().splitlines():
        record = json.loads(line)
        retained[record['id']] = record['result']
    base = ['--r3-inputs', a.r3_inputs, '--r3-inputs-sha256', a.r3_inputs_sha256]
    cases = [dict(id=c['id'], kind='healthy' if c['expected_status'] != 'COUNTEREXAMPLE' else 'retained_mutant',
                  args=c['args'] + base, expected_status=c['expected_status'], required=None, retained=c['id'])
             for c in sealed]
    contention = R3_INPUTS['cap_contention']
    for cfg in contention['configurations']:
        h = 2 * cfg['legs'] * cfg['quantity'] - 1
        label = f"contention-{cfg['kind']}-{cfg['legs']}-{cfg['quantity']}-H{h}"
        cases.append(dict(id=label, kind='healthy', expected_status='EXHAUSTED', required=None, retained=None,
                          args=['--model', 'supply', '--kind', cfg['kind'], '--plan', contention['plan'],
                                '--route', contention['route'], '--legs', str(cfg['legs']),
                                '--quantity', str(cfg['quantity']), '--r3-cap-headroom', str(h)] + base))
    plain = ['--model', 'supply', '--kind', 'create', '--plan', 'burn', '--route', 'ordinary']
    terminal = ['--model', 'supply', '--kind', 'mint', '--plan', 'burn', '--route', 'terminal']
    faults = []
    for fault in R3_S7_PROOF_FAULTS:
        faults += [('create-burn-ordinary-1-1', plain, fault, 'r3_proof_refused_unchanged'),
                   ('mint-burn-terminal-1-1', terminal, fault, 'r3_proof_refused_unchanged')]
    faults.append(('create-burn-ordinary-1-1', plain, R3_KEY_FAULT, 'r3_replay_refused_unchanged'))
    for kind in ('mint', 'create', 'add'):
        faults.append((f'contention-{kind}-1-1-H1', ['--model', 'supply', '--kind', kind, '--plan', 'burn',
                       '--route', 'ordinary', '--r3-cap-headroom', '1'], 'r3_cap_stale_read', 'cumulative_cap'))
    contended = ['--model', 'supply', '--kind', 'mint', '--plan', 'burn', '--route', 'ordinary', '--r3-cap-headroom', '1']
    faults.append(('contention-mint-1-1-H1', contended, 'cap_bypass', 'cumulative_cap'))
    faults.append(('contention-mint-1-1-H1', contended, 'stall:0:0', 'r3_progress_or_cap_blocked:0:0'))
    for label, args, fault, required in faults:
        cases.append(dict(id=f'r3fault-{fault}-{label}', kind='r3_fault', expected_status='COUNTEREXAMPLE',
                          required=required, retained=None,
                          args=args + ['--legs', '1', '--quantity', '1', '--fault', fault, '--assertion', required] + base))
    heavy = lambda c: '--legs' in c['args'] and (c['args'][c['args'].index('--legs')+1] == '3' or (
        'create' in c['args'] and c['args'][c['args'].index('--legs')+1] == '2' and '--r3-cap-headroom' not in c['args']))
    cases = [c for c in cases if not heavy(c)] + [c for c in cases if heavy(c)]  # heaviest last
    if a.only_ids:
        wanted = set(a.only_ids.split(','))
        cases = [c for c in cases if c['id'] in wanted]
    outdir.mkdir()
    results = []
    began = time.monotonic()
    def execute(case, attempt):
        argv = [sys.executable, '-I', '-B', str(pathlib.Path(__file__).resolve()), '--spec', a.spec] + case['args']
        three = '--legs' in argv and argv[argv.index('--legs')+1] == '3'
        then = time.monotonic()
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=920 if three else 140)
        elapsed = time.monotonic() - then
        with (outdir/'EXECUTIONS.jsonl').open('a') as stream:
            stream.write(json.dumps({'id': case['id'], 'attempt': attempt, 'argv': argv[3:],
                                     'exit': proc.returncode, 'stdout': proc.stdout, 'stderr': proc.stderr,
                                     'elapsed_seconds': elapsed}, sort_keys=True) + '\n')
        return proc, elapsed, json.loads(proc.stdout)

    unexpected = []
    for case in cases:
        # Wall-clock cutoffs are load-dependent: a time-cutoff INCOMPLETE run of
        # a case expected to complete is logged and re-executed (at most three
        # attempts). Every attempt stays in EXECUTIONS.jsonl; a cutoff is never proof.
        for attempt in (1, 2, 3):
            proc, elapsed, out = execute(case, attempt)
            if not (out['status'] == 'INCOMPLETE' and case['expected_status'] != 'INCOMPLETE'
                    and 'time cutoff' in (out.get('reason') or '')):
                break
        witness = out.get('witness') or {}
        static_failed = sorted(x['assertion'] for x in out.get('r3_static', []) if not x['holds'])
        item = {'id': case['id'], 'kind': case['kind'], 'route': case['id'], 'mode': case['id'],
                'exit': proc.returncode, 'status': out['status'], 'expected_status': case['expected_status'],
                'states_seen': out.get('discovered'), 'edges_examined': out.get('edges_checked'),
                'edges_retained_alphabet': out.get('edges_checked_retained_alphabet'),
                'state_set_sha256': out.get('state_set_sha256'), 'cap': out.get('cap'),
                'runtime_seconds': round(elapsed, 3), 'static_failed': static_failed, 'attempts': attempt,
                'assertion': (witness.get('assertions') or [None])[0], 'required_assertion': case['required'],
                'trace_length': len(witness['prefix_events']) + ('event' in witness) if witness else None,
                'retained_property_at_witness': ','.join(witness.get('retained_properties_failing', [])) or None}
        ok = out['status'] == case['expected_status']
        if case['retained']:
            old = retained[case['retained']]
            match = (old['status'] == out['status'] and old.get('discovered') == out.get('discovered')
                     and old.get('edges_checked') == out.get('edges_checked_retained_alphabet')
                     and (old.get('witness') or {}).get('assertions') == witness.get('assertions'))
            item['retained_reproduction'] = match
            item['retained'] = {'status': old['status'], 'discovered': old.get('discovered'),
                                'edges_checked': old.get('edges_checked'),
                                'assertions': (old.get('witness') or {}).get('assertions')}
            item['required_assertion'] = item['retained']['assertions'][0] if item['retained']['assertions'] else None
            ok = ok and match and (static_failed == [] or case['id'] == 'field-controls')
        if case['kind'] == 'r3_fault':
            ok = ok and proc.returncode == 1 and item['assertion'] == case['required']
            fault = case['args'][case['args'].index('--fault')+1]
            want = (['r3_key_authenticated_only'] if fault == R3_KEY_FAULT else
                    ['r3_proof_admission_table'] if fault in R3_PROOF_FAULTS else [])
            ok = ok and static_failed == want
        elif case['id'].startswith('contention-'):
            ok = ok and proc.returncode == 0 and not static_failed
        item['as_expected'] = ok
        results.append(item)
        print(json.dumps({k: item[k] for k in ('id', 'status', 'exit', 'states_seen', 'runtime_seconds',
                                               'assertion', 'as_expected')}), flush=True)
        if not ok:
            unexpected.append(case['id'])
    final = {'unexpected': unexpected,'scope': 'SP2-17 S7 r3 executable defensive cases; analysis only, no native execution',
             'checker_sha256': hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
             'spec_sha256': hashlib.sha256(pathlib.Path(a.spec).read_bytes()).hexdigest(),
             'r3_inputs_sha256': a.r3_inputs_sha256,
             'retained_sealed_cases_sha256': RETAINED_SEALED_CASES_SHA256, 'retained_runs_sha256': RETAINED_RUNS_SHA256,
             'executions_sha256': hashlib.sha256((outdir/'EXECUTIONS.jsonl').read_bytes()).hexdigest(),
             'r3_bounds': {'authority_set_size_max': R3_NMAX, 'threshold_rules_per_size_vector': len(r3_rules()),
                           'unbound_variants': len(R3_UNBOUND_VARIANTS),
                           'cap_headroom_rule': R3_INPUTS['cap_contention']['headroom_rule']},
             'total_runtime_seconds': round(time.monotonic() - began, 3),
             'results': results, 'native_execution': False}
    (outdir/'RESULTS_R3.json').write_text(json.dumps(final, indent=1, sort_keys=True) + '\n')
    return 1 if unexpected else 0


def main():
    global R3_INPUTS
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--spec', required=True)
    p.add_argument('--model', choices=('supply', 'domain', 'fields'))
    p.add_argument('--cases', help='Exact JSON case manifest; no discovery')
    p.add_argument('--run-dir', help='New bounded evidence subdirectory for this campaign')
    p.add_argument('--kind', choices=('mint', 'create', 'add'), default='create')
    p.add_argument('--plan', choices=('burn', 'preserve'), default='burn')
    p.add_argument('--route', choices=('ordinary', 'terminal'), default='ordinary')
    p.add_argument('--legs', type=int, choices=(1, 2, 3), default=1)
    p.add_argument('--quantity', type=int, choices=(1, 2), default=1)
    p.add_argument('--selected', type=int, default=0)
    p.add_argument('--seconds', type=float, default=120)
    p.add_argument('--states', type=int, default=250000)
    p.add_argument('--fault', default='none')
    p.add_argument('--assertion', default='all')
    p.add_argument('--r3-inputs', help='hash-pinned R3_INPUTS.json')
    p.add_argument('--r3-inputs-sha256')
    p.add_argument('--r3-cap-headroom', type=int, help='contention: cap = initial issued + H, H < N*q')
    p.add_argument('--r3-suite', action='store_true')
    p.add_argument('--retained-cases', help='retained SEALED_CASES.json (hash-pinned)')
    p.add_argument('--retained-runs', help='retained sealed_campaign/RUNS.jsonl (hash-pinned)')
    p.add_argument('--only-ids', help='comma-separated suite case ids (re-run of load-induced cutoffs)')
    a = p.parse_args()
    if a.r3_inputs:
        R3_INPUTS = json.loads(pinned(a.r3_inputs, a.r3_inputs_sha256 or ''))
    if a.r3_suite:
        if not (R3_INPUTS and a.run_dir and a.retained_cases and a.retained_runs):
            p.error('--r3-suite requires --r3-inputs, --run-dir, --retained-cases, --retained-runs')
        pinned(a.spec, RETAINED_EXPECTATIONS_SHA256)
        return r3_suite(a)
    if a.r3_cap_headroom is not None and not (a.model == 'supply' and a.route == 'ordinary'
                                              and 0 <= a.r3_cap_headroom < 2 * a.legs * a.quantity):
        p.error('contention headroom must satisfy 0 <= H < N*q on an ordinary supply graph')
    if a.cases:
        if not a.run_dir:
            p.error('--cases requires --run-dir')
        outdir = pathlib.Path(a.run_dir)
        if outdir.exists():
            p.error('campaign directory already exists')
        data = json.loads(pathlib.Path(a.cases).read_text())
        outdir.mkdir()
        records = []
        for case in data['cases']:
            argv = [sys.executable, '-I', '-B', str(pathlib.Path(__file__).resolve()), '--spec', a.spec]
            argv += case['args']
            then = time.monotonic()
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  timeout=920 if '--legs' in argv and argv[argv.index('--legs')+1] == '3' else 140)
            try:
                result = json.loads(proc.stdout)
            except ValueError:
                result = {'status': 'INVOCATION_OR_CHECKER_ERROR'}
            record = {'id': case['id'], 'argv': argv, 'cwd': str(pathlib.Path.cwd()),
                'exit': proc.returncode, 'stdout': proc.stdout, 'stderr': proc.stderr,
                'elapsed_seconds': time.monotonic()-then, 'expected_status': case['expected_status'],
                'actual_status': result['status'], 'result': result}
            with (outdir/'RUNS.jsonl').open('a') as stream:
                stream.write(json.dumps(record, sort_keys=True)+'\n')
            records.append(record)
            print(json.dumps({'id': case['id'], 'exit': proc.returncode, 'status': result['status'],
                              'states': result.get('discovered'), 'elapsed': record['elapsed_seconds']}), flush=True)
            if result['status'] != case['expected_status']:
                return 1
        return 0
    if not a.model:
        p.error('--model or --cases required')
    max_seconds = 900 if a.model in ('supply', 'domain') and a.legs == 3 and a.fault == 'none' else 120
    if not 0 < a.seconds <= max_seconds or not 1 <= a.states <= 250000 or not 0 <= a.selected < a.legs:
        p.error('owner bounds exceeded')
    if a.model == 'supply' and a.plan == 'preserve' and a.route == 'terminal':
        p.error('terminal burn requires burn-and-retire; not an available progress configuration')
    spec_path = pathlib.Path(a.spec)
    raw = spec_path.read_bytes()
    spec = json.loads(raw)
    out = field_controls(spec) if a.model == 'fields' else run(a, spec)
    if a.model == 'supply' and R3_INPUTS is not None:
        out['r3_static'] = r3_static(r3_auth_domain(a), a.fault if a.fault.startswith('r3_') else '')
        if out['status'] == 'EXHAUSTED' and not all(x['holds'] for x in out['r3_static']):
            out['status'] = 'COUNTEREXAMPLE'
    elif a.model == 'fields' and R3_INPUTS is not None:
        out['r3_static'] = r3_static([], '')
    out['spec_sha256'] = hashlib.sha256(raw).hexdigest()
    out['checker_sha256'] = hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()
    print(json.dumps(out, sort_keys=True))
    return 2 if out['status'] == 'INCOMPLETE' else 1 if out['status'] == 'COUNTEREXAMPLE' else 0


if __name__ == '__main__':
    sys.exit(main())
