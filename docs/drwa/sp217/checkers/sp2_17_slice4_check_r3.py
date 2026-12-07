#!/usr/bin/env python3
"""S4 revision 3: retained S4 finite relations plus executable defensive cases.

Revision 3 copies the retained checker qualification/tools/sec05/
sp2_17_slice4_check.py (SHA-256 652920eb...1e25, unchanged) and adds the
SP2-17 hostile adequacy review C-2 cases for S4 (review L146-148): hostile
canonical-promotion evidence, including the owner entry 242 epoch-start
metachain proof, and within-set / cross-set defects of the emergency
narrow/lift approval composition. The r3 events are appended to the end of
the state-independent alphabet; in the healthy relation each is refused by a
real guard, so retained state counts are reproduced. Each r3 fault switch
removes one guard and must be detected. C-1 is ADEQUATE for S4 (review L135)
and C-3 is not raised for S4; neither is added here.

S4 finite expected relations, not native implementation or runtime evidence.

Bounds and clause-derived predicates are inputs in SPEC.json. The alphabet is
state-independent, identical for healthy/faulted runs. Assertion code is separate
from guards and checks every accepted/denied transition and actor/leg progress.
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


RECIPIENT_EXPECTATIONS = {}  # populated only from a hash-bound, prewritten table


class Holder(NamedTuple):
    pending: tuple
    final: tuple
    local: int = 0
    converged: int = 0
    opened: int = 0
    read: int = -1
    effect: int = 0             # ghost dependent permission, never token credit
    replacement: int = 0
    foreign: int = 0            # attempted foreign-domain A/B/A, not canonical state
    residue: int = 0


class CAS(NamedTuple):
    owner: int = 0
    committed: int = 0
    branch: int = 0
    seen: tuple = (-1, -1)
    published: tuple = (0, 0)
    epoch: int = -1             # -1 absent, 0 initial zero, 1 arbitrary retained nonzero
    aborted: int = 0
    residue: int = 0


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


# --- S4-specific r3 cases --------------------------------------------------
# Promotion (review L148; M4-orig L44, M4 L30; OD-242): the canonical evidence
# presented to `promote` is a hostile proof (six common cases).
# Narrow/lift (review L147; M4-orig L42, L55; Part A L4633-4636, L1189): a lift
# needs Program Administration and a separately mapped independent approval
# slot, each meeting its own set's full threshold. "Enforce required distinct
# set IDs and key material at every applicable installation/use" (A L4636) and
# "independent-role separation" (A L1189): a signer of one class's set never
# counts toward the other class. PA-only / Emergency-only / PA+Emergency
# composition stays in the retained authority/emergency_class tags.
R3S4_CLASSES = ('program_administration', 'independent_slot')
R3S4_POOL_FAULT = 'r3s4_pool_class_members'
R3S4_QUORUM_CASES = tuple(c for c in R3_PROOF_CASES if c != 'epoch_start_metachain_proof')
R3S4_FAULTS = sorted(set(R3_PROOF_FAULTS) | {R3S4_POOL_FAULT})


def r3s4_class_admit(cert, borrowed, fault=''):
    """One class's approval over its own set. `borrowed` are signers of the
    other class's set presented in this class's bitmap."""
    if not borrowed:
        return r3_admit(cert, fault)
    if fault != R3S4_POOL_FAULT:
        return False  # separation guard: another class's signer never counts here
    # Fault: rosters pooled; borrowed signers count toward this set's threshold.
    others_ok = r3_admit(cert._replace(rule=(0,)*len(cert.rule)), '')
    return others_ok and len(cert.bitmap)+len(borrowed) >= cert.rule[cert.n-1]


def r3s4_lift_admit(approvals, fault=''):
    return all(c in approvals and r3s4_class_admit(*approvals[c], fault) for c in R3S4_CLASSES)


def r3s4_lift_specimens():
    """(case, defective class, approvals) over every (n <= R3_NMAX, rule)."""
    for n in range(1, R3_NMAX+1):
        for rule in r3_rules():
            spec = r3_specimens(n, rule)
            t, m = rule[n-1], tuple(range(n))
            for ctl in R3_PROOF_CONTROLS:
                yield ctl, None, {c: (spec[ctl], ()) for c in R3S4_CLASSES}
            for bad in R3S4_CLASSES:
                other = [c for c in R3S4_CLASSES if c != bad][0]
                for case in R3S4_QUORUM_CASES:
                    if case in spec:
                        yield case, bad, {bad: (spec[case], ()), other: (spec['valid_full_set'], ())}
                own = R3Cert(n, rule, m[:t-1], frozenset(m[:t-1]), frozenset(m), False)
                yield 'cross_class_signer', bad, {bad: (own, ((other, 0),)), other: (spec['valid_full_set'], ())}


R3S4_LIFT_CASES = R3S4_QUORUM_CASES + ('cross_class_signer',)
_R3S4_CACHE = {}


def r3s4_lift_accepted(case, cls, fault=''):
    key = (case, cls, fault)
    if key not in _R3S4_CACHE:
        _R3S4_CACHE[key] = any(r3s4_lift_admit(a, fault) for c, b, a in r3s4_lift_specimens()
                               if c == case and b == cls)
    return _R3S4_CACHE[key]


def r3s4_lift_table(fault=''):
    table = {}
    for case, cls, approvals in r3s4_lift_specimens():
        row = table.setdefault(case if cls is None else case+'@'+cls, {'specimens': 0, 'admitted': 0})
        row['specimens'] += 1
        row['admitted'] += r3s4_lift_admit(approvals, fault)
    bad = [c for c, row in table.items()
           if (c in R3_PROOF_CONTROLS and row['admitted'] != row['specimens'])
           or (c not in R3_PROOF_CONTROLS and row['admitted'])]
    return {'assertion': 'r3s4_lift_admission_table', 'holds': not bad,
            'failing_cases': sorted(bad), 'table': table}


def r3s4_static(fault=''):
    return [r3_proof_table(fault), r3s4_lift_table(fault)]


def r3s4_events(legs, scenario):
    for j in range(legs):
        for case in R3_PROOF_CASES:
            yield ('r3_proof', j, case)
    if legs == 3 and scenario == 'lift':
        for actor in (1, 2):
            for cls in R3S4_CLASSES:
                for case in R3S4_LIFT_CASES:
                    yield ('r3_lift', 2, (actor, cls, case))


def r3s4_step(s, e, scenario, foreign_leg, fault):
    """Hostile evidence is refused unless its guard admits it; an admitted item
    acts exactly as the corresponding valid promotion / lift write."""
    k, j, v = e
    if k == 'r3_proof':
        if not r3_proof_accepted(v, fault):
            return s, False
        return holder_step(s, ('promote', j, 'valid'), scenario, foreign_leg, 'healthy')
    actor, cls, case = v
    if not r3s4_lift_accepted(case, cls, fault):
        return s, False
    return holder_step(s, ('write', j, (actor, 'valid')), scenario, foreign_leg, 'healthy')


def r3s4_assert(s, e, n, accepted):
    """Independent postcondition: hostile evidence is refused and leaves the
    whole holder state equal to its prestate."""
    name = 'r3_proof_refused_unchanged' if e[0] == 'r3_proof' else 'r3_lift_refused_unchanged'
    failures = [name] if accepted or n != s else []
    if not accepted and n != s:
        failures.append('reject_atomicity')
    return failures


def put(xs, i, x, logic_fault='healthy'):
    # Qualification faults alter this helper's actual update semantics.
    if logic_fault == 'put_drop':
        return xs
    if logic_fault == 'put_next_index':
        i = (i+1) % len(xs)
    if logic_fault == 'put_zero_other':
        return tuple(x if k == i else 0 for k in range(len(xs)))
    return xs[:i] + (x,) + xs[i+1:]


def unique(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError('duplicate JSON key: '+k)
        d[k] = v
    return d


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load(path):
    global RECIPIENT_EXPECTATIONS
    q = Path(path).absolute()
    if q != q.resolve(strict=True):
        raise ValueError('noncanonical manifest path')
    m = json.loads(q.read_text(), object_pairs_hook=unique)
    for row in m['inputs']:
        p = Path(row['path'])
        if p != p.resolve(strict=True) or sha(p) != row['sha256']:
            raise ValueError('input identity changed: '+str(p))
    if sha(__file__) != m['checker_sha256']:
        raise ValueError('checker identity changed')
    spec = json.loads(Path(m['spec']).read_text(), object_pairs_hook=unique)
    if spec['caps'] != dict(states=250000, seconds=120, healthy_three_leg_seconds=900):
        raise ValueError('owner caps changed')
    table_path = Path(m['recipient_table'])
    if str(table_path) not in {entry['path'] for entry in m['inputs']}:
        raise ValueError('unbound recipient table')
    table = json.loads(table_path.read_text(), object_pairs_hook=unique)
    expected = {}
    for row in table['rows']:
        key = (row[0], row[1], tuple(row[2]), tuple(row[3]), row[5], row[6], row[7], row[8])
        if key in expected or row[9] not in (0, 1):
            raise ValueError('duplicate or malformed expectation row')
        expected[key] = row[9]
    RECIPIENT_EXPECTATIONS = expected
    return spec


def guard_names(spec):
    return tuple(spec['guards']) + tuple('domain_'+x for x in spec['domain_loci'])


def alphabet(spec, legs, model, scenario=None):
    if model == 'cas':
        for actor in (1, 2):
            for k in ('claim', 'observe', 'commit', 'publish', 'abort'):
                yield (k, actor, 'valid')
        yield ('guardian', 0, '')
        yield ('restart', 0, '')
        return
    for j in range(legs):
        for actor in (1, 2):
            yield ('write', j, (actor, 'valid'))
            for g in guard_names(spec):
                variants = ('wrong', 'zero', 'missing') if g.startswith('domain') else ('invalid',)
                for v in variants:
                    yield ('write', j, (actor, g+':'+v))
        for evidence in ('valid', 'missing', 'nonfinal', 'conflicting', 'wrong_origin', 'wrong_root', 'wrong_item', 'wrong_ancestry'):
            yield ('promote', j, evidence)
    for k in ('currentize', 'converge', 'resume'):
        yield (k, 0, 'valid')
        yield (k, 0, 'invalid')
    for v in ('valid', 'pending_only', 'source_replica', 'stale_ceb', 'expired_eligibility', 'expired_clearance', 'wrong_epoch', 'receive_restricted'):
        yield ('read', 0, v)
    for k in ('replace', 'guardian', 'restart', 'foreign_b', 'foreign_a'):
        yield (k, 0, '')
    if scenario is not None:
        yield from r3s4_events(legs, scenario)


def gate(s, scenario, logic_fault='healthy'):
    # Only the transition calls this implementation. Assertions use the table.
    if logic_fault == 'gate_always_true':
        return True
    final = s.final
    if logic_fault == 'gate_pending_as_final':
        final = tuple(p or f for p, f in zip(s.pending, s.final))
    if logic_fault != 'gate_ignore_records':
        for j in range(min(2, len(final))):
            positive = (scenario != 'grant') if final[j] == 0 else (scenario != 'revoke')
            if logic_fault == 'gate_revocation_as_positive' and scenario == 'revoke':
                positive = True
            if not positive:
                return False
    if logic_fault == 'gate_pending_denies_old_positive' and any(s.pending[:2]):
        return False
    active_head = (scenario == 'lift') if len(final) == 3 and final[2] == 0 else (len(final) == 3 and scenario != 'lift')
    if logic_fault in ('gate_ignore_records', 'gate_ignore_holder_head'):
        active_head = False
    opened = s.opened
    if logic_fault == 'gate_ignore_resume':
        opened = True
    if logic_fault == 'gate_convergence_is_resume':
        opened = s.opened or s.converged
    return bool(opened and s.local and not active_head)


def holder_step(s, e, scenario, foreign_leg, fault):
    k, j, v = e
    if k in ('r3_proof', 'r3_lift'):
        return r3s4_step(s, e, scenario, foreign_leg, fault)
    if fault == 'reject_atomicity':
        n, accepted = holder_step(s, e, scenario, foreign_leg, 'healthy')
        if not accepted:
            return s._replace(residue=1), False
        return n, accepted
    if k == 'write':
        actor, variant = v
        key = variant.split(':')[0]
        bad = variant != 'valid'
        if bad and fault != 'writer_'+key:
            return s, False
        if fault == 'writer_progress_'+str(j)+'_'+str(actor) and not bad:
            return s, False
        if not s.local and fault != 'writer_state':
            return s, False
        if s.pending[j] == actor or s.final[j] == actor:
            return (s._replace(residue=1), True) if fault == 'writer_duplicate' else (s, True)
        if s.pending[j] or s.final[j] or any(s.final) or s.read >= 0:
            return s, False
        n = s._replace(pending=put(s.pending, j, actor, fault))
        if fault == 'writer_result':
            n = s._replace(final=put(s.final, j, actor, fault))
        return n, True
    if k == 'promote':
        if not s.pending[j] or v != 'valid' and fault != 'promotion_evidence':
            return s, False
        if s.read >= 0 and fault != 'promotion_order':
            return s, False
        if fault == 'promotion_progress_'+str(j):
            return s, False
        n = s._replace(final=tuple(p or f for p, f in zip(s.pending, s.final)), pending=(0,)*len(s.pending))
        if fault == 'promotion_result':
            n = n._replace(pending=s.pending)
        return n, True
    if k == 'currentize':
        if v != 'valid':
            return s, False
        return s._replace(local=1, converged=1 if fault == 'currentize_result' else s.converged), True
    if k == 'converge':
        if v != 'valid':
            return s, False
        return s._replace(converged=1, opened=1 if fault == 'converge_result' else s.opened), True
    if k == 'resume':
        if (v != 'valid' or not s.local or not s.converged) and fault != 'resume_authority':
            return s, False
        return s._replace(opened=0 if fault == 'resume_result' else 1), True
    if k == 'read':
        if s.read >= 0 or fault == 'reader_progress':
            return s, False
        value = int(gate(s, scenario, fault) and v == 'valid')
        if fault == 'recipient_result':
            value = 1-value
        n = s._replace(read=value, effect=value)
        if fault == 'recipient_locality':
            n = n._replace(pending=put(s.pending, 0, 2, fault))
        return n, True
    if k == 'replace':
        if s.replacement or not any(s.final):
            return s, False
        n = s._replace(pending=tuple(f or p for f, p in zip(s.final, s.pending)), final=(0,)*len(s.final), read=-1, effect=0, replacement=1)
        if fault == 'replacement_result':
            # A dependent permission survives after its promotion disappeared.
            n = n._replace(effect=1)
        return n, True
    if k == 'guardian':
        return (s._replace(local=0), True) if fault == 'guardian_equivalence' else (s, True)
    if k == 'restart':
        return (s._replace(pending=(0,)*len(s.pending)), True) if fault == 'restart_identity' and any(s.pending) else (s, True)
    if k in ('foreign_b', 'foreign_a'):
        expected = 0 if k == 'foreign_b' else 1
        if s.foreign != expected:
            return s, False
        n = s._replace(foreign=expected+1)
        if fault == 'foreign_result':
            n = n._replace(pending=put(s.pending, foreign_leg, 2, fault))
        return n, True
    raise ValueError('unknown event')


def holder_assert(s, e, n, accepted, scenario, foreign_leg):
    k, j, v = e
    if k in ('r3_proof', 'r3_lift'):
        return r3s4_assert(s, e, n, accepted)
    if not accepted:
        return ['reject_atomicity'] if s != n else []
    if k == 'write':
        actor, variant = v
        if variant != 'valid':
            return ['writer_'+variant.split(':')[0]]
        if not s.local or s.pending[j] not in (0, actor) or s.final[j] not in (0, actor):
            return ['writer_state']
        if s.pending[j] == actor or s.final[j] == actor:
            return ['writer_duplicate'] if n != s else []
        # Exact result/frame: all other keys, finals, permission, controls unchanged.
        if any(s.final) or s.read >= 0:
            return ['writer_state']
        expected = s._replace(pending=tuple(actor if index == j else value for index, value in enumerate(s.pending)))
        return ['writer_result'] if n != expected else []
    if k == 'promote':
        if v != 'valid' or not s.pending[j]:
            return ['promotion_evidence']
        if s.read >= 0:
            return ['promotion_order']
        expected = s._replace(final=tuple(p or f for p, f in zip(s.pending, s.final)), pending=(0,)*len(s.pending))
        return ['promotion_result'] if n != expected else []
    if k in ('currentize', 'converge'):
        field = 'local' if k == 'currentize' else 'converged'
        expected = s._replace(**{field: 1})
        return [k+'_result'] if v != 'valid' or n != expected else []
    if k == 'resume':
        if v != 'valid' or not s.local or not s.converged:
            return ['resume_authority']
        return ['resume_result'] if n != s._replace(opened=1) else []
    if k == 'read':
        key = (len(s.pending), scenario, s.pending, s.final, s.local, s.converged, s.opened, v)
        expected_value = RECIPIENT_EXPECTATIONS[key]
        if s.read >= 0 or n.read != expected_value or n.effect != expected_value:
            return ['recipient_result']
        return ['recipient_locality'] if n._replace(read=s.read, effect=s.effect) != s else []
    if k == 'replace':
        expected_pending = tuple(s.final[i] if s.final[i] else s.pending[i] for i in range(len(s.final)))
        expected = s._replace(pending=expected_pending, final=(0,)*len(s.final), read=-1, effect=0, replacement=1)
        return ['replacement_result'] if s.replacement or not any(s.final) or n != expected else []
    if k == 'guardian':
        return ['guardian_equivalence'] if n != s else []
    if k == 'restart':
        return ['restart_identity'] if n != s else []
    if k in ('foreign_b', 'foreign_a'):
        prior = 0 if k == 'foreign_b' else 1
        return ['foreign_result'] if s.foreign != prior or n != s._replace(foreign=prior+1) else []
    raise ValueError('missing transition postcondition')


def cas_step(s, e, fault):
    k, a, _ = e
    i = a-1
    if fault == 'cas_progress_'+str(a) and k in ('claim', 'observe', 'commit', 'publish'):
        return s, False
    if k == 'claim':
        if s.owner or s.committed:
            return s, False
        n = s._replace(owner=a, epoch=0)
        return (n._replace(epoch=1), True) if fault == 'cas_claim_result' else (n, True)
    if k == 'observe':
        if not s.owner and not s.committed:
            return s, False
        obs = 2*s.branch + int(bool(s.committed))
        n = s._replace(seen=put(s.seen, i, obs, fault))
        return (n._replace(seen=put(s.seen, i, -1, fault)), True) if fault == 'cas_observe_result' else (n, True)
    if k == 'commit':
        if s.owner != a or s.committed:
            return s, False
        return (s, True) if fault == 'cas_commit_result' else (s._replace(committed=1), True)
    if k == 'abort':
        if s.owner != a or s.committed or s.aborted:
            return s, False
        n = s._replace(owner=0, epoch=-1, branch=1, aborted=1)
        return (n._replace(epoch=0), True) if fault == 'cas_abort_result' else (n, True)
    if k == 'publish':
        if s.published[i]:
            return s, True
        if (not s.committed or s.seen[i] != 2*s.branch+1) and fault != 'cas_committed_resolution':
            return s, False
        n = s._replace(published=put(s.published, i, 1, fault))
        return (n._replace(epoch=0), True) if fault == 'cas_publish_result' and s.epoch == 1 else (n, True)
    if k == 'guardian':
        return (s._replace(epoch=0), True) if fault == 'cas_guardian_result' and s.epoch == 1 else (s, True)
    if k == 'restart':
        return (s._replace(seen=(-1, -1)), True) if fault == 'cas_restart_result' and s.seen != (-1, -1) else (s, True)
    raise ValueError('unknown CAS event')


def cas_assert(s, e, n, accepted):
    k, a, _ = e
    i = a-1
    if not accepted:
        return ['cas_reject_atomicity'] if s != n else []
    if k == 'claim':
        expected = s._replace(owner=a, epoch=0)
        return ['cas_claim_result'] if s.owner or s.committed or n != expected else []
    if k == 'observe':
        expected = s._replace(seen=tuple((2*s.branch+int(bool(s.committed))) if index == i else value for index, value in enumerate(s.seen)))
        return ['cas_observe_result'] if not (s.owner or s.committed) or n != expected else []
    if k == 'commit':
        return ['cas_commit_result'] if s.owner != a or s.committed or n != s._replace(committed=1) else []
    if k == 'abort':
        expected = s._replace(owner=0, epoch=-1, branch=1, aborted=1)
        return ['cas_abort_result'] if s.owner != a or s.committed or s.aborted or n != expected else []
    if k == 'publish':
        if s.published[i]:
            return ['cas_publish_result'] if n != s else []
        if not s.committed or s.seen[i] != 2*s.branch+1:
            return ['cas_committed_resolution']
        return ['cas_publish_result'] if n != s._replace(published=tuple(1 if index == i else value for index, value in enumerate(s.published))) else []
    if k in ('guardian', 'restart'):
        return ['cas_'+k+'_result'] if n != s else []
    raise ValueError('missing CAS postcondition')


def step(s, e, scenario, foreign_leg, fault):
    if isinstance(s, Holder):
        return holder_step(s, e, scenario, foreign_leg, fault)
    if fault == 'cas_reject_atomicity':
        n, accepted = cas_step(s, e, 'healthy')
        return (s._replace(residue=1), False) if not accepted else (n, accepted)
    return cas_step(s, e, fault)


def assertions(s, e, n, accepted, scenario, foreign_leg):
    return holder_assert(s, e, n, accepted, scenario, foreign_leg) if isinstance(s, Holder) else cas_assert(s, e, n, accepted)


def progress(s, outcomes):
    checks = {}
    by_event = {e: (n, a) for e, n, a in outcomes}
    if isinstance(s, Holder):
        for j in range(len(s.pending)):
            if s.local and not any(s.final) and s.read < 0 and not s.pending[j]:
                for actor in (1, 2):
                    n, a = by_event[('write', j, (actor, 'valid'))]
                    checks['writer_progress_'+str(j)+'_'+str(actor)] = bool(a and n.pending[j] == actor)
            if s.pending[j] and s.read < 0:
                n, a = by_event[('promote', j, 'valid')]
                checks['promotion_progress_'+str(j)] = bool(a and n.final[j] == s.pending[j] and not n.pending[j])
        if s.read < 0:
            n, a = by_event[('read', 0, 'valid')]
            checks['reader_progress'] = bool(a and n.read >= 0)
    else:
        for actor in (1, 2):
            i = actor-1
            k = None
            if not s.owner and not s.committed:
                k = 'claim'
            elif s.owner == actor and not s.committed:
                k = 'commit'
            elif s.committed and not s.published[i]:
                k = 'publish' if s.seen[i] == 2*s.branch+1 else 'observe'
            if k:
                n, a = by_event[(k, actor, 'valid')]
                checks['cas_progress_'+str(actor)] = bool(a and n != s)
    return checks


def property_names(spec, legs, model):
    if model == 'cas':
        return ['cas_reject_atomicity', 'cas_claim_result', 'cas_observe_result', 'cas_commit_result', 'cas_abort_result', 'cas_committed_resolution', 'cas_publish_result', 'cas_guardian_result', 'cas_restart_result', 'cas_progress_1', 'cas_progress_2']
    return (['writer_'+g for g in guard_names(spec)] +
            ['reject_atomicity', 'writer_state', 'writer_duplicate', 'writer_result', 'promotion_evidence', 'promotion_order', 'promotion_result', 'currentize_result', 'converge_result', 'resume_authority', 'resume_result', 'recipient_result', 'recipient_locality', 'replacement_result', 'guardian_equivalence', 'restart_identity', 'foreign_result', 'reader_progress'] +
            ['writer_progress_'+str(j)+'_'+str(a) for j in range(legs) for a in (1, 2)] +
            ['promotion_progress_'+str(j) for j in range(legs)] +
            ['r3_proof_refused_unchanged', 'r3_lift_refused_unchanged'])


def trace_to(parents, s):
    trace = []
    while parents[s] is not None:
        prior, e = parents[s]
        trace.append(dict(event=e, before=prior._asdict(), after=s._asdict()))
        s = prior
    return trace[::-1]


def explore(spec, legs, model, scenario, foreign_leg, fault, epoch, smoke=False, only=None):
    begin = time.monotonic()
    seconds = 900 if model == 'holder' and legs == 3 and fault == 'healthy' else 120
    cap = 250000
    start = Holder((0,)*legs, (0,)*legs) if model == 'holder' else (CAS() if epoch == 'fresh' else CAS(committed=1, epoch=0 if epoch == 'zero' else 1))
    parents, depth = {start: None}, {start: 0}
    queue = deque([start])
    events = tuple(alphabet(spec, legs, model, scenario if model == 'holder' else None))
    expanded = edges = 0
    closed_depths, inputs, progress_counts = Counter(), Counter(), Counter()
    status, hit, trace, isolated = 'exhausted', None, [], None
    max_expanded_depth = -1
    while queue:
        s = queue.popleft()
        outcomes = []
        for e in events:
            n, accepted = step(s, e, scenario, foreign_leg, fault)
            edges += 1
            inputs[repr(e)] += 1
            outcomes.append((e, n, accepted))
            failures = assertions(s, e, n, accepted, scenario, foreign_leg)
            relevant = [x for x in failures if only is None or x == only]
            if relevant:
                status, hit = 'counterexample', relevant[0]
                trace = trace_to(parents, s)+[dict(event=e, before=s._asdict(), after=n._asdict(), accepted=accepted)]
                isolated = {'enabled_assertion': hit, 'failures': failures, 'healthy_transition': None}
                hn, ha = step(s, e, scenario, foreign_leg, 'healthy')
                isolated['healthy_transition'] = dict(after=hn._asdict(), accepted=ha, violations=assertions(s, e, hn, ha, scenario, foreign_leg))
                break
            if n not in parents:
                if len(parents) == cap:
                    status = 'incomplete_state_cutoff'
                    break
                parents[n], depth[n] = (s, e), depth[s]+1
                queue.append(n)
                closed = n.read >= 0 if model == 'holder' else all(n.published)
                if closed:
                    closed_depths[depth[n]] += 1
            if time.monotonic()-begin >= seconds:
                status = 'incomplete_time_cutoff'
                break
        if status != 'exhausted':
            break
        pc = progress(s, outcomes)
        progress_counts.update(pc.keys())
        failed = [k for k, good in pc.items() if not good and (only is None or only == k)]
        if failed:
            status, hit = 'counterexample', failed[0]
            trace = trace_to(parents, s)
            healthy = [(e, *step(s, e, scenario, foreign_leg, 'healthy')) for e in events]
            isolated = dict(enabled_assertion=hit, failures=failed, state=s._asdict(), healthy_progress=progress(s, healthy))
            break
        expanded += 1
        max_expanded_depth = max(max_expanded_depth, depth[s])
        if smoke:
            status = 'smoke_only'
            break
    digest = hashlib.sha256()
    for state in sorted(parents, key=repr):
        digest.update((repr(state)+'\n').encode())
    return dict(status=status, assertion=hit, model=model, state_set_sha256=digest.hexdigest(), alphabet_size=len(events), scenario=scenario, legs=legs, foreign_leg=foreign_leg, fault=fault, epoch=epoch,
                states=len(parents), edges=edges, fully_expanded_states=expanded, frontier=len(parents)-expanded,
                max_discovered_depth=max(depth.values()), max_fully_expanded_depth=max_expanded_depth,
                closed_state_definition='one recipient read observed' if model == 'holder' else 'both writers published after committed resolution',
                closed_states=sum(closed_depths.values()), closed_state_depth_histogram=dict(closed_depths),
                caps=dict(seconds=seconds, states=cap), elapsed_seconds=time.monotonic()-begin,
                named_assertions=property_names(spec, legs, model), input_counts=dict(inputs), progress_checks=dict(progress_counts),
                trace=trace, isolated_control=isolated,
                scope='Decoded holder expected relation only; no native route, crypto, partial persistence, supply/transfer, G3 codec, consensus/finality or volume evidence.')


def r3_case_runs(manifest_path):
    m = json.loads(Path(manifest_path).read_text(), object_pairs_hook=unique)
    cases = json.loads(Path(m['retained_cases']).read_text(), object_pairs_hook=unique)
    healthy_runs = json.loads(Path(m['retained_healthy_runs']).read_text(), object_pairs_hook=unique)
    bound = {entry['path'] for entry in m['inputs']}
    if m['retained_cases'] not in bound or m['retained_healthy_runs'] not in bound:
        raise ValueError('unbound retained case inventory')
    retained = {}
    for run in healthy_runs:
        out = json.loads(run['stdout'])
        retained[tuple(run['argv'][5:])] = out
    return m, cases, retained


R3S4_RUNS = (
    # (label, args, required assertion); --only-assertion isolates the r3 assertion
    *[('promotion_'+f, ['--scenario', 'grant', '--legs', '1', '--fault', f,
                        '--only-assertion', 'r3_proof_refused_unchanged'], 'r3_proof_refused_unchanged')
      for f in sorted(R3_PROOF_FAULTS)],
    *[('lift_'+f, ['--scenario', 'lift', '--legs', '3', '--foreign-leg', '0', '--fault', f,
                   '--only-assertion', 'r3_lift_refused_unchanged'], 'r3_lift_refused_unchanged')
      for f in sorted(set(R3_PROOF_FAULTS) - {'r3_accept_epoch_start_proof'} | {R3S4_POOL_FAULT})],
)


def r3s4_expected_static(fault):
    if fault == 'r3_accept_epoch_start_proof':
        return ['r3_proof_admission_table']
    if fault == R3S4_POOL_FAULT:
        return ['r3s4_lift_admission_table']
    return ['r3_proof_admission_table', 'r3s4_lift_admission_table']


def r3_suite(manifest_path, output):
    spec = load(manifest_path)
    m, cases, retained = r3_case_runs(manifest_path)
    base = Path(manifest_path).resolve().parent
    output = Path(output).resolve()
    if not output.is_relative_to(base):
        raise ValueError('output must remain inside the admitted evidence increment')
    output.mkdir(exist_ok=False)
    log_path = output/'EXECUTIONS.jsonl'
    plan = [('healthy', c['id'], c['args'], None) for c in cases['healthy']]
    plan += [('retained_mutant', c['id'], c['args'], c['expect']) for c in cases['faults']]
    plan += [('r3_fault', label, args, req) for label, args, req in R3S4_RUNS]
    results = []
    with log_path.open('x') as log:
        for kind, label, args, required in plan:
            argv = [sys.executable, '-I', '-B', str(Path(__file__).resolve()), str(Path(manifest_path).resolve())] + list(args)
            began = time.monotonic()
            run = subprocess.run(argv, cwd=base, capture_output=True, text=True)
            runtime = time.monotonic()-began
            log.write(json.dumps({'argv': argv[3:], 'exit': run.returncode, 'stdout': run.stdout,
                                  'stderr': run.stderr}, sort_keys=True)+'\n')
            log.flush()
            out = json.loads(run.stdout)
            fault = out['fault']
            static = r3s4_static('' if fault == 'healthy' else fault)
            static_failed = sorted(x['assertion'] for x in static if not x['holds'])
            item = dict(kind=kind, route=label, mode=fault, exit=run.returncode, status=out['status'],
                        assertion=out['assertion'], required_assertion=required, states_seen=out['states'],
                        edges_examined=out['edges'], runtime_seconds=round(runtime, 3),
                        static_failed=static_failed, args=list(args))
            if kind == 'healthy':
                old = retained[tuple(args)]
                retained_alphabet = len(tuple(alphabet(spec, out['legs'], out['model'])))
                same = all(out[k] == old[k] for k in ('states', 'closed_states', 'max_discovered_depth',
                                                       'frontier', 'closed_state_depth_histogram'))
                edges_ok = (old['edges'] == old['states']*retained_alphabet and
                            out['edges'] == out['states']*out['alphabet_size'])
                item.update(retained_reproduction=same and edges_ok, retained_states=old['states'],
                            retained_edges=old['edges'], retained_alphabet=retained_alphabet,
                            r3_alphabet=out['alphabet_size'], state_set_sha256=out['state_set_sha256'],
                            closed_states=out['closed_states'])
                ok = run.returncode == 0 and out['status'] == 'exhausted' and same and edges_ok and not static_failed
            else:
                ok = run.returncode == 1 and out['status'] == 'counterexample' and out['assertion'] == required
                iso = out['isolated_control'] or {}
                healthy = iso.get('healthy_transition')
                item.update(trace_length=len(out['trace']), trace_events=[x['event'] for x in out['trace']],
                            healthy_control=healthy)
                if kind == 'r3_fault':
                    last = out['trace'][-1]
                    k, j, v = last['event']
                    mapped = ('promote', j, 'valid') if k == 'r3_proof' else ('write', j, (v[0], 'valid'))
                    before = Holder(**{x: tuple(y) if isinstance(y, list) else y for x, y in last['before'].items()})
                    after = Holder(**{x: tuple(y) if isinstance(y, list) else y for x, y in last['after'].items()})
                    item['retained_property_at_witness'] = holder_assert(
                        before, mapped, after, True, out['scenario'], out['foreign_leg']) or None
                    ok = (ok and healthy is not None and not healthy['accepted'] and not healthy['violations']
                          and static_failed == r3s4_expected_static(fault))
            item['as_expected'] = ok
            results.append(item)
            print(json.dumps(item, sort_keys=True), flush=True)
            if not ok:
                raise ValueError('unexpected outcome; retained execution: '+str(log_path))
    final = dict(scope='SP2-17 S4 r3 executable defensive cases; analysis only, no native execution',
                 caps=spec['caps'], r3_bounds=dict(authority_set_size_max=R3_NMAX,
                 threshold_rules_per_size_vector=len(r3_rules()), lift_classes=list(R3S4_CLASSES)),
                 checker_sha256=sha(__file__), manifest_sha256=sha(manifest_path),
                 spec_sha256=sha(m['spec']), executions_sha256=sha(log_path),
                 results=results, native_execution=False)
    (output/'RESULTS_R3.json').write_text(json.dumps(final, indent=1, sort_keys=True)+'\n')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('manifest')
    p.add_argument('--r3-suite', metavar='OUTPUT')
    p.add_argument('--model', choices=('holder', 'cas'), default='holder')
    p.add_argument('--legs', type=int, choices=(1, 2, 3), default=1)
    p.add_argument('--scenario', choices=('grant', 'revoke', 'lift'), default='grant')
    p.add_argument('--foreign-leg', type=int, default=0)
    p.add_argument('--fault', default='healthy')
    p.add_argument('--epoch', choices=('fresh', 'zero', 'nonzero'), default='fresh')
    p.add_argument('--smoke', action='store_true')
    p.add_argument('--only-assertion')
    args = p.parse_args()
    if args.r3_suite:
        r3_suite(args.manifest, args.r3_suite)
        return 0
    spec = load(args.manifest)
    names = property_names(spec, args.legs, args.model)
    allowed = ['healthy']+names+list(spec['logic_faults'])+(R3S4_FAULTS if args.model == 'holder' else [])
    if not 0 <= args.foreign_leg < args.legs or args.fault not in allowed:
        raise ValueError('fault/leg outside bound')
    if args.only_assertion and args.only_assertion not in names:
        raise ValueError('unknown isolated assertion')
    result = explore(spec, args.legs, args.model, args.scenario, args.foreign_leg, args.fault, args.epoch, args.smoke, args.only_assertion)
    print(json.dumps(result, indent=1))
    # r3: exit 1 on a counterexample, 3 on a cutoff (retained main always exited 0).
    return 1 if result['status'] == 'counterexample' else 3 if result['status'].startswith('incomplete') else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as error:
        print(json.dumps({'tool_error': str(error)}), file=sys.stderr)
        sys.exit(2)
