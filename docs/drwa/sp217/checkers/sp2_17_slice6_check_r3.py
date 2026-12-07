#!/usr/bin/env python3
"""S6 revision 3: retained S6 projections plus executable defensive cases.

Revision 3 copies the retained checker qualification/tools/sec05/
sp2_17_slice6_check.py (SHA-256 0373b6fe...d0f11bd823bfcb5e9f7028d0,
unchanged) and adds, only under --r3, the SP2-17 hostile adequacy review S6
cases (review L166-178): P17 transfer-role mutations through raw, protected and
generated paths (Part A L2484-2486, L5156, L6555; Security Spec P17 L325), P02
raw manager replacement and public conversion before and after activation
(Part A L5151, L5162, L6556; Security Spec P02 L310), and C-1 re-presentation
of an applied effect with one unauthenticated field varied (Part A L10471;
owner entry 177(a)). Without --r3 every retained case runs exactly as before.
Expected r3 outcomes come from a separate hash-pinned expectations file; the
transition guards never read it. Counterexamples exit 1 (the retained checker
exited 0 and reported them as data).

Bounded offline S6 projections; no native implementation/admission credit.

Transitions never call oracle() or consume its decision tables. Experimental
state categories and independent expectations are supplied by the manifest.
"""
import argparse
import collections
import hashlib
import itertools
import json
import pathlib
import sys
import subprocess
import time
from typing import NamedTuple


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


# --- S6-specific r3 cases --------------------------------------------------
R3_P17_KINDS = ('limited_transfer_set', 'limited_transfer_unset', 'transfer_role_address_add',
                'transfer_role_address_delete', 'transfer_role_assignment')
R3_P17_PATHS = ('raw', 'protected', 'generated')
R3_P02_KINDS = ('manager_replacement', 'public_conversion')
R3_ADMIN_BITS = R3_P17_KINDS + R3_P02_KINDS
# Transition-side deny matrices (regulated tokens). A fault switch removes
# exactly one entry. The expected outcomes live in the r3 expectations file.
R3_P17_DENY = frozenset((k, p) for k in R3_P17_KINDS for p in R3_P17_PATHS)
R3_P02_DENY = {0: frozenset(R3_P02_KINDS), 1: frozenset(R3_P02_KINDS)}  # activation phase -> denied kinds


def r3_fault_table():
    """fault switch -> assertion that must detect it."""
    faults = {f'r3_p17_accept:{k}:{p}': 'r3_p17_post' for k in R3_P17_KINDS for p in R3_P17_PATHS}
    faults['r3_p17_intercept_ordinary'] = 'r3_p17_post'
    for k in R3_P02_KINDS:
        faults[f'r3_p02_accept_before:{k}'] = 'r3_p02_post'
        faults[f'r3_p02_accept_after:{k}'] = 'r3_p02_post'
    faults['r3_p02_intercept_ordinary'] = 'r3_p02_post'
    faults[R3_KEY_FAULT] = 'r3_replay_refused_unchanged'
    return faults


def r3_admin_ops(args):
    return args.r3 and args.model in ('request', 'effect')


def r3_events(args):
    if not args.r3 or args.model == 'storage':
        return
    for actor, leg in itertools.product(range(2), range(args.legs)):
        yield 'r3_replay', actor, leg, 'varied_unbound'
    if not r3_admin_ops(args):
        return
    yield 'r3_activate', 0, 0, 'valid'
    for actor, leg in itertools.product(range(2), range(args.legs)):
        if args.tokens[leg] == 'EGLD':
            continue  # no ESDT role/manager surface on a native-EGLD leg
        for k, p in itertools.product(R3_P17_KINDS, R3_P17_PATHS):
            yield 'r3_p17', actor, leg, f'{k}:{p}'
        for k in R3_P02_KINDS:
            yield 'r3_p02', actor, leg, f'{k}:raw'


def r3_transition(args, state, event):
    op, actor, leg, variant = event
    mask, values, (act, admin) = state
    fault = args.fault
    if op == 'r3_activate':
        return (mask, values, (1, admin)), 'activated' if not act else 'unchanged'
    if op == 'r3_replay':
        idx = actor * args.legs + leg
        if values[idx] >= 1 and not r3_replay_refused(('effect', actor, leg), (0,), fault):
            values = list(values)
            values[idx] = 2
            return (mask, tuple(values), (act, admin)), 'protected'
        return state, 'deny'
    kind, path = variant.split(':')
    if args.tokens[leg] == 'ordinary':
        # DRWA does not intercept ordinary tokens; the native baseline decides.
        if fault == op + '_intercept_ordinary':
            return state, 'deny'
        return state, 'native'
    if op == 'r3_p17':
        deny = R3_P17_DENY - ({(kind, path)} if fault == f'r3_p17_accept:{kind}:{path}' else set())
        denied = (kind, path) in deny
    else:
        removed = {f'r3_p02_accept_before:{kind}': 0, f'r3_p02_accept_after:{kind}': 1}.get(fault)
        deny = R3_P02_DENY[act] - ({kind} if removed == act else set())
        denied = kind in deny
    if denied:
        return state, 'deny'
    admin = list(admin)
    admin[leg] |= 1 << R3_ADMIN_BITS.index(kind)
    return (mask, values, (act, tuple(admin))), 'native'


def r3_oracle(args, r3spec, state, event):
    """Independent expected post-state from the r3 expectations file."""
    op, actor, leg, variant = event
    mask, values, (act, admin) = state
    if op == 'r3_activate':
        return (mask, values, (1, admin)), 'activated' if not act else 'unchanged'
    if op == 'r3_replay':
        return state, 'deny'
    kind, path = variant.split(':')
    table = r3spec['p17' if op == 'r3_p17' else 'p02']
    if args.tokens[leg] == 'ordinary':
        return state, table['ordinary_outcome']
    phase = 'after_activation' if act else 'before_activation'
    return state, table['regulated_outcome'][kind][path][phase]


def r3_initial(args, initial):
    return initial + ((0, (0,) * args.legs),) if args.r3 and args.model != 'storage' else initial


def r3_auth_domain(args):
    return [('effect', a, l) for a in range(2) for l in range(args.legs)] if args.r3 else []


def load_r3_expectations(path, digest):
    raw = pathlib.Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('r3 expectations identity changed')
    spec = json.loads(raw)
    for kind in R3_P17_KINDS:
        for p in R3_P17_PATHS:
            spec['p17']['regulated_outcome'][kind][p]['before_activation']
    return spec


def events(args, spec):
    # No guard/eligibility filtering: invalid submissions and duplicates remain.
    ops = {'request': ('classify', 'invalidate', 'request'),
           'effect': ('classify', 'invalidate', 'effect'),
           'domain': ('consume',),
           'storage': ('set', 'delete', 'migrate')}[args.model]
    variants = spec['variants']
    if args.model == 'storage':
        variants = list(spec['storage_values']) + spec['storage_other_variants']
    for op, actor, leg, variant in itertools.product(ops, range(2), range(args.legs), variants):
        # The bound restricts foreign cycling to one leg, not actor eligibility.
        if variant in ('foreignA', 'foreignB') and leg != args.selected:
            continue
        yield op, actor, leg, variant


def transition(args, state, event):
    if event[0].startswith('r3_'):
        return r3_transition(args, state, event)
    if len(state) == 3:  # r3 state: retained (mask, values) plus (activation, admin)
        after, outcome = retained_transition(args, state[:2], event)
        return after + state[2:], outcome
    return retained_transition(args, state, event)


def retained_transition(args, state, event):
    op, actor, leg, variant = event
    mask, values = state
    values = list(values)
    idx = actor * args.legs + leg
    bit = 1 << idx
    valid = variant in ('valid', 'duplicate')
    fault = args.fault
    outcome = 'deny'
    if fault.startswith('stall:') and op == 'request' and valid:
        stopped_actor = int(fault.split(':')[1])
        if actor == stopped_actor:
            return state, 'deny'
    if fault == f'stall:{actor}:{leg}' and valid:
        if op in ('effect', 'consume', 'set'):
            return state, 'deny'
        if op == 'request':
            return state, 'deny'
    if fault == f'stall_classify:{actor}:{leg}' and op == 'classify':
        return state, 'deny'
    if op == 'classify':
        if valid or fault == 'classify_accept_invalid':
            mask |= bit
            outcome = 'classified'
    elif op == 'invalidate':
        if valid:
            mask &= ~bit
            outcome = 'invalidated'
            if fault == 'invalidate_all':
                mask = 0
    elif op in ('request', 'effect'):
        positions = range(args.legs) if op == 'request' else (leg,)
        required = [actor * args.legs + j for j in positions if args.tokens[j] != 'EGLD']
        classified = all(mask & (1 << j) for j in required)
        if fault == 'first_only' and required:
            classified = bool(mask & (1 << required[0]))
        if fault == op + '_skip_classification':
            classified = True
        permitted = args.policy != 'public-denied'
        if fault == 'unclassified_route' and variant == 'unclassified':
            valid = True
            classified = True
            permitted = True
        if fault == op + '_accept_invalid':
            valid = True
        if valid and classified and permitted:
            outcome = 'native' if args.policy == 'ordinary' else 'protected'
            for j in positions:
                k = actor * args.legs + j
                if values[k] == 0:
                    values[k] = 1
                elif fault == op + '_double':
                    values[k] = 2
    elif op == 'consume':
        if valid or fault == 'consume_foreign':
            values[idx] = 1
            outcome = 'accepted'
    elif op in ('set', 'delete'):
        if variant in ('valid', 'duplicate', 'value2'):
            values[idx] = (2 if variant == 'value2' else 1) if op == 'set' else 0
            outcome = 'native'
        if fault == op + '_system_alias':
            values[-1] = 0
        if fault == 'lookalike_stolen' and leg == 1:
            return state, 'deny'
    elif op == 'migrate':
        if valid or variant == 'value2':
            outcome = 'native'
        if fault == 'migrate_drop_system' and valid:
            values[-1] = 0
    return (mask, tuple(values)), outcome


def oracle(args, spec, state, event):
    """Exact post-state, independently specified outside transition guards."""
    op, actor, leg, variant = event
    if op.startswith('r3_'):
        return r3_oracle(args, spec['_r3'], state, event)
    if len(state) == 3:
        after, outcome = oracle(args, spec, state[:2], event)
        return after + state[2:], outcome
    mask, old = state
    values = list(old)
    idx = actor * args.legs + leg
    outcome = 'deny'
    if op == 'classify':
        # Input-validity truth table is independent of transition implementation.
        if spec['domain_decisions'][variant]:
            mask = mask | (1 << idx)
            outcome = 'classified'
    elif op == 'invalidate':
        if spec['domain_decisions'][variant]:
            mask = mask & ~(1 << idx)
            outcome = 'invalidated'
    elif op in ('request', 'effect'):
        indexes = ([actor * args.legs + j for j in range(args.legs)]
                   if op == 'request' else [idx])
        needed = sum(1 << k for k in indexes if args.tokens[k % args.legs] != 'EGLD')
        decision_key = [args.policy, (mask & needed) == needed, variant]
        allowed = spec['_route_table'][tuple(decision_key)]
        if allowed:
            outcome = {'ordinary': 'native', 'protected': 'protected'}[args.policy]
            for k in indexes:
                values[k] = 1
    elif op == 'consume':
        if spec['domain_decisions'][variant]:
            values[idx] = 1
            outcome = 'accepted'
    elif op == 'set':
        if variant in spec['storage_values']:
            values[idx] = spec['storage_values'][variant]
            outcome = 'native'
    elif op == 'delete':
        if variant in spec['storage_values']:
            values[idx] = spec['storage_initial_user']
            outcome = 'native'
    elif op == 'migrate' and variant in spec['storage_values']:
        outcome = 'native'
    # Migration preserves all logical user values AND both system records.
    return (mask, tuple(values)), outcome


def assertion_names(args):
    ops = {'request': ('classify', 'invalidate', 'request'),
           'effect': ('classify', 'invalidate', 'effect'),
           'domain': ('consume',), 'storage': ('set', 'delete', 'migrate')}[args.model]
    names = [op + '_post' for op in ops]
    if r3_admin_ops(args):
        names += ['r3_activate_post', 'r3_p17_post', 'r3_p02_post']
    if args.r3 and args.model != 'storage':
        names += ['r3_replay_refused_unchanged']
    for actor, leg in itertools.product(range(2), range(args.legs)):
        if args.model in ('request', 'effect') and args.tokens[leg] != 'EGLD':
            names.append(f'classify_progress:{actor}:{leg}')
        if args.policy != 'public-denied' or args.model in ('domain', 'storage'):
            names.append(f'progress:{actor}:{leg}')
    return names


def explore(args, spec):
    started = time.monotonic()
    count = 2 * args.legs
    initial = (0, (0,) * count)
    if args.model == 'storage':
        initial = (0, (0,) * count + tuple(spec['storage_initial_system']))
    initial = r3_initial(args, initial)
    parent = {initial: None}
    depths = {initial: 0}
    queue = collections.deque([initial])
    reverse = [collections.defaultdict(set), collections.defaultdict(set)]
    expanded = 0
    names = assertion_names(args)
    enabled = set(names if not args.assert_only else [args.assert_only])
    if not enabled <= set(names):
        raise ValueError('assertion is outside this graph')
    alphabet = tuple(events(args, spec)) + tuple(r3_events(args))
    edge_count = 0

    def report(status, violation=None, witness=None):
        frontier_depth = min((depths[s] for s in queue), default=None)
        goals = [s for s in parent if all(v == 1 for v in s[1][:count])]
        goal_depths = dict(sorted(collections.Counter(depths[s] for s in goals).items()))
        closed_depths = {} if args.model == 'storage' else goal_depths
        return {'status': status, 'model': args.model, 'route': args.route,
                'policy': args.policy, 'tokens': args.tokens, 'actors': 2,
                'legs': args.legs, 'selected_foreign_leg': args.selected,
                'fault': args.fault, 'assertions': sorted(enabled),
                'discovered': len(parent), 'expanded': expanded,
                'fully_expanded_depth': frontier_depth - 1 if frontier_depth is not None else max(depths.values()),
                'closed_state_depths': closed_depths,
                'closed_states': sum(closed_depths.values()),
                'closed_state_meaning': ('No terminal storage state; generic keys remain writable. Goal depths describe the target user values only.'
                                         if args.model == 'storage' else 'Every actor/leg obligation applied once; classifier invalidation can still change readiness, never applied identity.'),
                'goal_state_depths': goal_depths,
                'maximum_discovered_depth': max(depths.values()), 'frontier': len(queue),
                'seconds': time.monotonic() - started,
                'bounds': {'seconds': args.seconds, 'states': args.states},
                'violation': violation, 'witness': witness, 'edges': edge_count,
                'representation': 'Symbolic request/effect or storage/context relation; no native codec, parser, gas, family, loaded-route, crash or network proof.'}

    while queue:
        if time.monotonic() - started >= args.seconds:
            return report('incomplete')
        state = queue[0]
        for event in alphabet:
            after, outcome = transition(args, state, event)
            edge_count += 1
            name = event[0] + '_post'
            edge = r3_edge_fault(state, f'r3_replay_{event[1]}_{event[2]}', after) if event[0] == 'r3_replay' else None
            if edge in enabled:
                name = edge
            if (edge in enabled) or (name in enabled and (after, outcome) != oracle(args, spec, state, event)):
                trail = []
                cursor = state
                while parent[cursor] is not None:
                    previous, previous_event = parent[cursor]
                    trail.append(previous_event)
                    cursor = previous
                return report('counterexample', name,
                              {'trace': list(reversed(trail)) + [event], 'before': state,
                               'actual': [after, outcome], 'expected': oracle(args, spec, state, event)})
            reverse[event[1]][after].add(state)
            if after not in parent:
                if len(parent) >= args.states:
                    return report('incomplete')
                parent[after] = state, event
                depths[after] = depths[state] + 1
                queue.append(after)
        queue.popleft()
        expanded += 1
    # Existential reachability from EVERY state under eventual lawful service.
    # This is not fairness of arbitrary infinite schedules or all-cycle liveness.
    for name in sorted(enabled):
        if 'progress:' not in name:
            continue
        actor, leg = map(int, name.split(':')[1:])
        idx = actor * args.legs + leg
        if name.startswith('classify_'):
            good = {s for s in parent if s[0] & (1 << idx)}
        else:
            good = {s for s in parent if s[1][idx] == 1}
        reachable = set(good)
        work = collections.deque(good)
        while work:
            for before in reverse[actor][work.popleft()]:
                if before not in reachable:
                    reachable.add(before)
                    work.append(before)
        if len(reachable) != len(parent):
            missing = next(s for s in parent if s not in reachable)
            return report('counterexample', name, {'unreachable_from': missing})
    return report('exhausted')


R3_COMPARED_FIELDS = ('status', 'discovered', 'expanded', 'violation', 'witness', 'closed_state_depths',
                      'goal_state_depths', 'maximum_discovered_depth', 'frontier', 'assertions')


def r3_witness_retained_property(args, spec, result):
    """Would a retained postcondition also reject the C-1 witness outcome?"""
    w = result.get('witness') or {}
    if not w.get('trace') or w['trace'][-1][0] != 'r3_replay':
        return None
    _, actor, leg, _ = w['trace'][-1]
    op = {'request': 'request', 'effect': 'effect', 'domain': 'consume'}[args.model]
    plain = argparse.Namespace(**{**vars(args), 'r3': False})
    before = tuple(w['before'][:2])
    before = (before[0], tuple(before[1]))
    want = oracle(plain, spec, before, (op, actor, leg, 'duplicate'))
    got = (w['actual'][0][0], tuple(w['actual'][0][1]))
    return op + '_post' if want[0] != got else None


def r3_suite(args):
    inputs_path = pathlib.Path(args.r3_inputs).resolve()
    inputs = json.loads(inputs_path.read_text())
    base = inputs_path.parent
    for item in inputs['inputs']:
        if hashlib.sha256(pathlib.Path(item['path']).read_bytes()).hexdigest() != item['sha256']:
            raise ValueError('input identity differs: ' + item['path'])
    if hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest() != inputs['checker_sha256']:
        raise ValueError('checker identity differs')
    output = pathlib.Path(args.output).resolve()
    if not output.is_relative_to(base):
        raise ValueError('output must remain inside the evidence increment')
    output.mkdir(exist_ok=False)
    expectations, retained_runs, r3exp = inputs['expectations'], inputs['retained_runs'], inputs['r3_expectations']
    r3sha = hashlib.sha256(pathlib.Path(r3exp).read_bytes()).hexdigest()
    me = str(pathlib.Path(__file__).resolve())
    retained = [json.loads(line) for line in pathlib.Path(retained_runs).read_text().splitlines()]
    cases = []
    for row in retained:
        argv = list(row['argv'][5:])
        cases.append(('retained_case', argv, json.loads(row['stdout']), row['case']))
        healthy = json.loads(row['stdout'])['fault'] == 'none' and '--states' not in argv
        model = argv[argv.index('--model') + 1]
        if healthy and model != 'storage':
            cases.append(('healthy', argv + ['--r3'], json.loads(row['stdout']), row['case']))
    configs = [['--model', 'request', '--route', 'System-SC', '--legs', '2', '--tokens', 'regulated,ordinary'],
               ['--model', 'effect', '--route', 'shard-built-in', '--legs', '2', '--tokens', 'regulated,ordinary']]
    for fault, assertion in sorted(r3_fault_table().items()):
        for config in configs:
            cases.append(('r3_fault', config + ['--r3', '--fault', fault], assertion, None))
    cases.append(('r3_fault', ['--model', 'domain', '--route', 'domain', '--legs', '1', '--tokens', 'regulated',
                               '--r3', '--fault', R3_KEY_FAULT], 'r3_replay_refused_unchanged', None))
    results = []
    began = time.monotonic()
    with (output / 'EXECUTIONS.jsonl').open('x') as log:
        for kind, argv, ref, retained_case in cases:
            full = [sys.executable, '-I', '-B', me, expectations, '--seconds',
                    '900' if ('--legs' in argv and argv[argv.index('--legs') + 1] == '3' and '--fault' not in argv) else '120'] + \
                   [a for i, a in enumerate(argv) if not (a == '--seconds' or (i and argv[i - 1] == '--seconds'))]
            if '--r3' in argv:
                full += ['--r3-expectations', r3exp, '--r3-expectations-sha256', r3sha]
            run = subprocess.run(full, cwd=base, capture_output=True, text=True)
            log.write(json.dumps({'kind': kind, 'argv': full[3:], 'exit': run.returncode, 'stdout': run.stdout,
                                  'stderr': run.stderr}, sort_keys=True) + '\n')
            log.flush()
            out = json.loads(run.stdout)
            label = ' '.join(a for a in argv if a not in ('--r3',))
            item = {'kind': kind, 'route': label, 'mode': out['fault'], 'exit': run.returncode,
                    'status': out['status'], 'assertion': out['violation'], 'states_seen': out['discovered'],
                    'edges_examined': out['edges'], 'runtime_seconds': round(out['runtime_seconds'], 3),
                    'static_failed': sorted(x['assertion'] for x in out.get('r3_static', []) if not x['holds'])}
            if kind == 'retained_case':
                same = {k: json.loads(json.dumps(out[k])) for k in R3_COMPARED_FIELDS} == \
                       {k: ref[k] for k in R3_COMPARED_FIELDS}
                exit_ok = run.returncode == {'exhausted': 0, 'counterexample': 1, 'incomplete': 2}[ref['status']]
                item.update(retained_case=retained_case, retained_reproduction=same, as_expected=same and exit_ok)
            elif kind == 'healthy':
                factor = 2 if out['model'] in ('request', 'effect') else 1  # activation phase bit
                item.update(retained_case=retained_case, retained_states=ref['discovered'],
                            retained_reproduction=f"states == {factor} x retained: {out['discovered'] == factor * ref['discovered']}",
                            as_expected=(run.returncode == 0 and out['status'] == 'exhausted' and not item['static_failed']
                                         and out['discovered'] == factor * ref['discovered']))
            else:
                trace = (out.get('witness') or {}).get('trace') or []
                ok = run.returncode == 1 and out['status'] == 'counterexample' and out['violation'] == ref
                if out['fault'] == R3_KEY_FAULT:
                    ok = ok and item['static_failed'] == ['r3_key_authenticated_only']
                plain = argparse.Namespace(model=out['model'], legs=out['legs'], tokens=out['tokens'],
                                           policy=out['policy'], r3=True)
                spec = json.loads(pathlib.Path(expectations).read_text())
                spec['_route_table'] = {tuple(r['key']): r['allow'] for r in spec['route_decisions']}
                item.update(required_assertion=ref, trace_length=len(trace),
                            trace_events=[list(e) for e in trace],
                            retained_property_at_witness=r3_witness_retained_property(plain, spec, out),
                            as_expected=ok)
            results.append(item)
            print(json.dumps(item, sort_keys=True), flush=True)
            if not item['as_expected']:
                raise ValueError('unexpected outcome; see ' + str(output / 'EXECUTIONS.jsonl'))
    final = {'scope': 'SP2-17 S6 r3 executable defensive cases; analysis only, no native execution',
             'checker_sha256': hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
             'r3_inputs_sha256': hashlib.sha256(inputs_path.read_bytes()).hexdigest(),
             'r3_expectations_sha256': r3sha,
             'executions_sha256': hashlib.sha256((output / 'EXECUTIONS.jsonl').read_bytes()).hexdigest(),
             'suite_runtime_seconds': round(time.monotonic() - began, 3),
             'results': results, 'native_execution': False}
    (output / 'RESULTS_R3.json').write_text(json.dumps(final, indent=1, sort_keys=True) + '\n')
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('expectations', type=pathlib.Path, nargs='?')
    parser.add_argument('--model', choices=['request', 'effect', 'storage', 'domain'])
    parser.add_argument('--route', choices=['System-SC', 'shard-built-in', 'generic-storage', 'domain'])
    parser.add_argument('--policy', choices=['ordinary', 'protected', 'public-denied'], default='protected')
    parser.add_argument('--legs', type=int, choices=[1, 2, 3], default=1)
    parser.add_argument('--tokens', default='regulated')
    parser.add_argument('--selected', type=int, default=0)
    parser.add_argument('--seconds', type=float, default=120)
    parser.add_argument('--states', type=int, default=250000)
    parser.add_argument('--fault', default='none')
    parser.add_argument('--assert-only')
    parser.add_argument('--r3', action='store_true', help='add the r3 defensive cases')
    parser.add_argument('--r3-expectations')
    parser.add_argument('--r3-expectations-sha256')
    parser.add_argument('--r3-suite', action='store_true')
    parser.add_argument('--r3-inputs')
    parser.add_argument('--output')
    args = parser.parse_args()
    if args.r3_suite:
        if not (args.r3_inputs and args.output):
            parser.error('--r3-suite requires --r3-inputs and --output')
        return r3_suite(args)
    if args.expectations is None or args.model is None or args.route is None:
        parser.error('expectations, --model and --route are required')
    args.tokens = args.tokens.split(',')
    if len(args.tokens) != args.legs or set(args.tokens) - {'regulated', 'ordinary', 'EGLD'}:
        parser.error('one explicit token category per leg required')
    if not 0 <= args.selected < args.legs:
        parser.error('selected foreign leg outside graph')
    cap = 900 if args.legs == 3 and args.fault == 'none' else 120
    if not 0 < args.seconds <= cap or not 0 < args.states <= 250000:
        parser.error('owner bounds exceeded')
    if args.fault.startswith('r3_') and (not args.r3 or args.fault not in r3_fault_table()):
        parser.error('unknown r3 fault switch')
    began = time.monotonic()
    spec = json.loads(args.expectations.read_text())
    spec['_route_table'] = {tuple(row['key']): row['allow'] for row in spec['route_decisions']}
    if args.r3:
        if not (args.r3_expectations and args.r3_expectations_sha256):
            parser.error('--r3 requires the pinned r3 expectations')
        spec['_r3'] = load_r3_expectations(args.r3_expectations, args.r3_expectations_sha256)
    result = explore(args, spec)
    result['checker_sha256'] = hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()
    result['expectations_sha256'] = hashlib.sha256(args.expectations.read_bytes()).hexdigest()
    if args.r3:
        fault = args.fault if args.fault.startswith('r3_') else ''
        result['r3_static'] = r3_static(r3_auth_domain(args), fault)
        failed = [x['assertion'] for x in result['r3_static'] if not x['holds']]
        if result['status'] == 'exhausted' and failed:
            result.update(status='counterexample', violation=failed[0])
        result['r3_expectations_sha256'] = args.r3_expectations_sha256
    result['runtime_seconds'] = time.monotonic() - began
    print(json.dumps(result, sort_keys=True))
    # r3: a counterexample is a FAIL (exit 1); incomplete is never proof (exit 2).
    return 2 if result['status'] == 'incomplete' else 1 if result['status'] == 'counterexample' else 0


if __name__ == '__main__':
    sys.exit(main())
