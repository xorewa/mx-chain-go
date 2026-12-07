#!/usr/bin/env python3
"""S13 conditional decoded contracts; stdlib, offline, no product execution.

Three separately bounded projections: plane entry/retained-path assessment,
release readiness/replicated NORMAL contribution, and one emergency successor.
Actual D04/D08, AR-01, G3 and AR-14 construction is not supplied by this file.

r3 (7 Dec 2026): byte copy of the retained checker
qualification/tools/sec05/sp2_17_slice13_check.py (SHA-256
49a505c0c796024a923b4d7c6b47cfc5d47e5e220522143b0a35364af0bb4a06) extended with
executable defensive cases from evidence/f_lanes/SP2-17_HOSTILE_ADEQUACY_REVIEW.md:
C-3 (unconditional): the retained `if t!='valid'` refusal-by-construction in
candidate() and observation() is replaced by a named guard chain; fault
r3_skip_guard_<tag> removes one guard. Without --r3 the retained relation and
outputs are otherwise unchanged (shown by retained reproduction).
--r3 --r3-cases PATH adds C-1 unauthenticated-field variants and C-2
certificate/proof specimens to the graph alphabet; --mode r3certs runs the
bounded proof-admission table; --mode r3seal runs the P14 terminal-seal race.
Expected r3 outcomes come from the cases JSON, never from transition code.
"""
import argparse
import collections
import dataclasses
import hashlib
import itertools
import json
from pathlib import Path
import time

@dataclasses.dataclass(frozen=True)
class State:
    trusted: bool = True
    repaired: bool = False
    entered: bool = False
    fs_applied: int = 0
    fs_ack: int = 0
    assessed: int = 0
    pending_release: bool = False
    qualified: bool = False
    ready: int = 0
    normal: bool = False
    normal_applied: int = 0
    normal_ack: int = 0
    active_release: str = 'predecessor_release'
    pending_head: bool = False
    item: bool = False
    eligible: bool = False
    promoted: bool = False
    arrived: int = 0
    applied: int = 0
    head_ack: int = 0
    version: int = 0
    mask: int = 1
    observation_count: int = 0
    identity: str = 'exact_family_instance_phase_dependencies'
    target: str = 'one_fixed_target'
    owner: str = 'same_prepared_owner'
    ordinary_admin_pending: bool = True
    business: str = 'same_business_fields'
    terminal: str = 'same_terminal_semantics_sink'
    meaning: str = 'same_persisted_profile_interpretation'
    token_lrc: str = 'closed_source_unchanged'
    root_fence: str = 'retained_installing'

@dataclasses.dataclass(frozen=True)
class R3State(State):
    # r3 only: (consumed keys, ((consumer slot, uses), ...)); absent without --r3
    r3: tuple = ((), ())


# ===== r3 C-2 proof admission (same text in every SP2-17 r3 checker) =====
# Transition side: r3_admit() evaluates a certificate/proof specimen with one
# separately removable check per fault switch. Expected side: the verdict label
# in the r3 cases JSON (graph) or r3_expected_admission() (table), which uses the
# JSON full_set_threshold value and set arithmetic, never r3_admit/r3_threshold.
R3_C2_FAULTS = ('r3_skip_threshold', 'r3_count_presented_signers', 'r3_skip_membership',
                'r3_skip_aggregate', 'r3_threshold_from_available', 'r3_accept_epoch_start')


def r3_threshold(rule, n):
    if rule == 'ceil(3n/5)':
        return -(-3 * n // 5)
    if rule == 'floor(2n/3)+1':
        return (2 * n) // 3 + 1
    raise ValueError(rule)


def r3_admit(cert, roster, canonical_route, fault):
    """Transition-side proof admission; each guard is removable by one fault."""
    members = roster['members']
    signers = list(cert['signers'])
    if fault != 'r3_count_presented_signers' and len(set(signers)) != len(signers):
        return False
    if fault != 'r3_skip_membership' and any(x not in members for x in signers):
        return False
    count = len(signers) if fault == 'r3_count_presented_signers' else len(set(signers))
    denominator = len(cert['available']) if fault == 'r3_threshold_from_available' else len(members)
    threshold = r3_threshold(roster['threshold_rule'], denominator)
    if cert.get('epoch_start') and canonical_route:
        if fault != 'r3_accept_epoch_start':
            return False
        threshold = roster['epoch_start_fallback_threshold']
    if fault != 'r3_skip_threshold' and count < threshold:
        return False
    if fault != 'r3_skip_aggregate' and sorted(set(cert['aggregate'])) != sorted(set(signers)):
        return False
    return True


def r3_expected_admission(cert, roster, canonical_route):
    """Independent expected rule (set form) for the exhaustive table."""
    presented = list(cert['signers'])
    distinct = set(presented)
    return (len(presented) == len(distinct)
            and distinct <= set(roster['members'])
            and len(distinct) >= roster['full_set_threshold']
            and set(cert['aggregate']) == distinct
            and not (canonical_route and cert.get('epoch_start')))


def r3_certificate_table(cases, fault):
    """Bounded exhaustive specimen table for both rosters.

    Signer multisets up to full_set_threshold+1 entries over members plus one
    non-member; aggregate exact / one dropped / one added / one swapped;
    available set full or truncated at every size; epoch-start both ways on
    the canonical roster. Expected verdicts come from r3_expected_admission.
    """
    rows = 0
    mismatches = []
    for name, roster in sorted(cases['certificates']['rosters'].items()):
        canonical = name == 'consensus'
        symbols = list(roster['members']) + [roster['non_member']]
        sizes = range(0, roster['full_set_threshold'] + 2)
        for size in sizes:
            for signers in itertools.combinations_with_replacement(symbols, size):
                distinct = sorted(set(signers))
                absent = [m for m in roster['members'] if m not in distinct]
                aggregates = [('exact', distinct)]
                if distinct:
                    aggregates.append(('drop', distinct[1:]))
                if absent:
                    aggregates.append(('add', sorted(distinct + absent[:1])))
                if distinct and absent:
                    aggregates.append(('swap', sorted(distinct[1:] + absent[:1])))
                availables = [list(roster['members'][:k]) for k in range(1, len(roster['members']) + 1)]
                for (agg_kind, aggregate), available, epoch in itertools.product(
                        aggregates, availables, (False, True) if canonical else (False,)):
                    cert = {'signers': list(signers), 'aggregate': aggregate,
                            'available': available, 'epoch_start': epoch}
                    actual = r3_admit(cert, roster, canonical, fault)
                    expected = r3_expected_admission(cert, roster, canonical)
                    rows += 1
                    if actual != expected and len(mismatches) < 3:
                        mismatches.append({'roster': name, 'cert': cert, 'aggregate_kind': agg_kind,
                                           'actual': actual, 'expected': expected})
    # Named specimens: expected verdict label from the cases JSON.
    specimen_rows = 0
    for name, roster in sorted(cases['certificates']['rosters'].items()):
        for specimen, data in sorted(cases['certificates']['specimen_data'][name].items()):
            label = cases['certificates']['specimens'][specimen]['expected']
            actual = r3_admit(data, roster, name == 'consensus', fault)
            specimen_rows += 1
            if actual != (label == 'as_valid') and len(mismatches) < 6:
                mismatches.append({'roster': name, 'specimen': specimen, 'actual': actual, 'expected_label': label})
    return {'status': 'COUNTEREXAMPLE' if mismatches else 'CHECKED_CASES', 'rows': rows,
            'specimen_rows': specimen_rows, 'mismatches': mismatches,
            'assertions': ['r3_c2_table']}


def r3_load_cases(path):
    cases = json.loads(Path(path).read_text())
    if cases.get('schema') != 'sp217-r3-defensive-cases-v1':
        raise SystemExit('r3 cases schema mismatch')
    return cases
# ===== end r3 C-2 proof admission =====


# ===== r3 S13 transition side: C-3 guard chain, C-1 keys, C-2 consumers =====
R3_CASES = {}
R3_TAG_GUARDS = {
    'foreignA': 'domain_not_foreign_A', 'foreignB': 'domain_not_foreign_B',
    'zero_domain': 'domain_nonzero', 'missing_domain': 'domain_present',
    'wrong_purpose': 'purpose_matches', 'wrong_subject': 'subject_matches',
    'wrong_target': 'target_matches', 'wrong_predecessor': 'predecessor_matches',
    'wrong_hash': 'hash_authenticated', 'wrong_phase': 'phase_matches',
    'old_instance': 'instance_current', 'nonfinal': 'canonical_final',
    'read_error': 'read_succeeds', 'storage_not_found': 'record_present',
    'committed_missing_result': 'result_committed', 'unreadable_record': 'record_decodes',
    'missing_ack': 'ack_present', 'elapsed_time': 'not_time_derived',
    'local_binary': 'not_local_binary', 'missing_funding': 'funded'}
R3_GUARD_TAG = {guard: tag for tag, guard in R3_TAG_GUARDS.items()}
R3_GUARD_ORDER = tuple(sorted(R3_GUARD_TAG))
R3_C1_FAULTS = ('r3_key_from_unbound', 'r3_skip_duplicate_check')
R3_C3_FAULTS = tuple('r3_skip_guard_' + tag for tag in R3_TAG_GUARDS)
R3_SEAL_FAULTS = ('r3_seal_admits', 'r3_seal_promotes_pending', 'r3_seal_discards_pending')
R3_T_CONSUMERS = {'head_promote': 'promoted', 'plane_ack': 'fs_ack', 'ready_ack': 'ready',
                  'normal_ack': 'normal_ack', 'head_ack': 'head_ack'}
R3_SEAL_BLOCKED = {'head_admit': 'r3_seal_admits', 'head_promote': 'r3_seal_promotes_pending'}


def r3_guards_pass(t, fault):
    """C-3: the presented evidence satisfies every guard except the one its tag
    falsifies; a guard refuses unless its own skip fault removes it."""
    falsified = None if t == 'valid' else R3_TAG_GUARDS[t]
    for guard in R3_GUARD_ORDER:
        if guard == falsified and fault != 'r3_skip_guard_' + R3_GUARD_TAG[guard]:
            return False
    return True


def r3_t_key(op, l, s, field, fault):
    key = (op, l, 0, s.target) if op == 'head_promote' else (op, l)
    return key + (field,) if fault == 'r3_key_from_unbound' else key


def r3_t_consumed(op, l, s):
    if op == 'head_promote':
        return s.promoted
    return bool(getattr(s, R3_T_CONSUMERS[op]) & (1 << l))


def r3_t_record(t, op, l, key):
    consumed, uses = t.r3
    counts = dict(uses)
    counts[(op, l)] = counts.get((op, l), 0) + 1
    return dataclasses.replace(t, r3=(tuple(sorted(set(consumed) | {key}, key=repr)),
                                      tuple(sorted(counts.items(), key=repr))))


def r3_step(s, ev, cfg, args):
    """Transition entry point with --r3."""
    op, a, l, t = ev
    f = args.fault
    if op == 'r3_variant':
        base, field = t.split('|')
        key = r3_t_key(base, l, s, field, f)
        if key in s.r3[0] and f != 'r3_skip_duplicate_check':
            return s
        if r3_t_consumed(base, l, s):
            # Lookup by key missed although the authenticated item was consumed:
            # the consumer opens a fresh record and consumes again.
            again = dataclasses.replace(s, observation_count=s.observation_count + 1) if base == 'head_promote' else s
            return r3_t_record(again, base, l, key)
        actual = candidate(s, (base, a, l, 'valid'), cfg, f)
        return r3_t_record(actual, base, l, key) if actual is not s and actual != s else actual
    if op == 'r3_cert':
        base, specimen = t.split('|')
        roster_name = R3_CASES['c2']['consumers'][base]['roster']
        cert = R3_CASES['certificates']['specimen_data'][roster_name][specimen]
        if not r3_admit(cert, R3_CASES['certificates']['rosters'][roster_name], roster_name == 'consensus', f):
            return s
        return r3_step(s, (base, a, l, 'valid'), cfg, args)
    actual = candidate(s, ev, cfg, f)
    if op in R3_T_CONSUMERS and actual is not s and actual != s:
        actual = r3_t_record(actual, op, l, r3_t_key(op, l, s, None, f))
    return actual


def r3_seal_step(st, ev, cfg, fault):
    """P14 race transition: retained head candidate() plus the terminal seal."""
    s, sealed = st
    op, a, l, t = ev
    if op == 'r3_seal':
        if sealed:
            return st
        if fault == 'r3_seal_discards_pending':
            s = dataclasses.replace(s, pending_head=False, item=False)
        return (s, True)
    if sealed and op in R3_SEAL_BLOCKED and fault != R3_SEAL_BLOCKED[op]:
        return st
    return (candidate(s, ev, cfg, 'none'), sealed)


def candidate(s,event,cfg,fault):
    op,a,l,t=event;n=cfg['legs'];bit=1<<l;all_loci=(1<<(n+1))-1
    if fault=='read_'+op and t in ['read_error','storage_not_found','committed_missing_result','unreadable_record','missing_ack','elapsed_time','local_binary']:t='valid'
    if fault=='foreign_'+op and t=='foreignA':t='valid'
    if not r3_guards_pass(t,fault):return s
    if fault=='identity_'+op:return dataclasses.replace(s,identity='wrong_identity')
    if fault==f'stall_{a}_{l}' and op=={'entry':'plane_ack','release':'ready_ack','head':'head_ack'}[cfg['kind']]:return s
    if fault==f'stall_apply_{a}_{l}' and op in ['apply_fail_safe','apply_normal','head_apply']:return s
    if fault==f'stall_origin_{a}' and op=={'entry':'enter_fail_safe','release':'commit_release','head':'head_admit'}[cfg['kind']]:return s
    if op=='base_repair' and cfg['kind'] in ['entry','release'] and l==n and (cfg['defect'] or cfg['catastrophic']) and not cfg['repair_unavailable']:
        return dataclasses.replace(s,repaired=True,root_fence='cleared_without_ACKs' if fault=='repair_clears_root' else s.root_fence)
    if op=='classifier_restore' and cfg['kind']=='entry' and l==n and s.repaired:return dataclasses.replace(s,trusted=True)
    if op=='enter_fail_safe' and cfg['kind']=='entry' and l==n and not cfg['blocked'] and (s.trusted or fault=='classifier_fails_open'):
        return dataclasses.replace(s,entered=True)
    if op=='apply_fail_safe' and cfg['kind']=='entry' and l<n and s.entered:return dataclasses.replace(s,fs_applied=s.fs_applied|bit)
    if op=='plane_ack' and cfg['kind']=='entry' and l<n and (s.fs_applied&bit or fault=='ack_without_apply'):return dataclasses.replace(s,fs_ack=s.fs_ack|bit)
    if op=='assess_path' and cfg['kind']=='entry' and s.trusted and (not cfg['defect'] or l!=cfg['defect_locus'] or s.repaired):return dataclasses.replace(s,assessed=s.assessed|bit)
    if op=='commit_release' and cfg['kind']=='release' and l==n and not cfg['blocked'] and not s.normal:return dataclasses.replace(s,pending_release=True)
    if op=='release_qualified' and cfg['kind']=='release' and l==n and s.pending_release:return dataclasses.replace(s,qualified=True,business='changed_business' if fault=='repair_changes_business' else s.business,meaning='dropped_required_meaning' if fault=='repair_changes_meaning' else s.meaning,fs_ack=0 if fault=='release_drops_entry_ACK' else s.fs_ack)
    if op=='assess_release' and cfg['kind']=='release' and (not cfg['defect'] or l!=cfg['defect_locus'] or s.repaired):return dataclasses.replace(s,assessed=s.assessed|bit)
    if op=='ready_ack' and cfg['kind']=='release' and s.pending_release and s.qualified and (s.assessed&bit or fault=='ready_through_defect'):return dataclasses.replace(s,ready=s.ready|bit)
    if op=='authorize_normal' and cfg['kind']=='release' and l==n and s.pending_release and s.qualified and (s.ready==all_loci or fault=='partial_ready'):
        return dataclasses.replace(s,normal=True,active_release='approved_repair_release',pending_release=False)
    if op=='apply_normal' and cfg['kind']=='release' and l<n and (s.normal or fault=='early_local_normal') and s.ready&bit:return dataclasses.replace(s,normal_applied=s.normal_applied|bit)
    if op=='normal_ack' and cfg['kind']=='release' and l<n and s.normal_applied&bit:return dataclasses.replace(s,normal_ack=s.normal_ack|bit)
    if op=='head_admit' and cfg['kind']=='head' and l==cfg['origin'] and not cfg['imposed'] and s.version==0 and not s.pending_head:
        if fault=='strict_superset' and cfg['head_op']=='equal':return s
        return dataclasses.replace(s,pending_head=True,item=True)
    if op=='origin_finality' and cfg['kind']=='head' and l==cfg['origin'] and s.pending_head:return dataclasses.replace(s,eligible=True)
    if op=='head_promote' and cfg['kind']=='head' and l==cfg['origin'] and s.pending_head and s.item and (s.eligible or fault=='promote_nonfinal'):
        return dataclasses.replace(s,pending_head=False,item=False,promoted=True,version=1,mask=0 if cfg['head_op']=='lift' else 3 if cfg['head_op']=='add' else 1,observation_count=1,applied=(1<<cfg['origin']) if cfg['scope']=='HOLDER' else s.applied)
    if op=='head_arrive' and cfg['kind']=='head' and cfg['scope']=='TOKEN' and l<n and s.promoted:return dataclasses.replace(s,arrived=s.arrived|bit)
    if op=='head_apply' and cfg['kind']=='head' and cfg['scope']=='TOKEN' and l<n and s.promoted and (s.arrived&bit or fault=='apply_before_arrival'):return dataclasses.replace(s,applied=s.applied|bit)
    if op=='head_ack' and cfg['kind']=='head' and cfg['scope']=='TOKEN' and l<n and s.applied&bit:return dataclasses.replace(s,head_ack=s.head_ack|bit)
    if op=='competing_head' and fault=='second_pending':return dataclasses.replace(s,pending_head=True,target='second_target')
    if op=='replay_head' and fault=='stale_replay' and s.promoted:return dataclasses.replace(s,version=0,mask=1)
    if op=='forbidden_leg' and fault=='erase_pending':return dataclasses.replace(s,ordinary_admin_pending=False)
    if op=='change_fixed_target' and fault=='splice_target':return dataclasses.replace(s,target='substituted_target',owner='repair_owner')
    if op=='lift_in_fail_safe' and fault=='repair_lifts':return dataclasses.replace(s,mask=0)
    if op=='invent_ack' and fault=='invent_ready':return dataclasses.replace(s,ready=all_loci)
    if op=='reopen_token' and fault=='repair_reopens':return dataclasses.replace(s,token_lrc='OPEN')
    if op=='alert' and fault=='alert_expires':return dataclasses.replace(s,mask=0,fs_ack=(1<<n)-1)
    if op=='restart' and fault=='restart_loses':return dataclasses.replace(s,identity='lost_restart_context')
    return s

# ===== r3 S13 expected side (reads the cases JSON; calls only retained expected()) =====
def r3_e_consumed(row, l, s):
    when = row['consumed_when']
    if 'field' in when:
        return bool(getattr(s, when['field']))
    return getattr(s, when['bit_field']) // 2 ** l % 2 == 1


def r3_e_key(op, row, l, s):
    if 'fixed target' in row['authenticated_key']:
        return (op, l, 0, s.target)
    return (op, l)


def r3_expected(s, ev, cfg, args):
    op, a, l, t = ev
    c1 = R3_CASES['c1']['consumers']
    if op == 'r3_variant':
        base, field = t.split('|')
        # An unauthenticated field has no authority: a consumed authenticated item
        # is refused unchanged; otherwise the unvaried presentation's outcome.
        if r3_e_consumed(c1[base], l, s):
            return None
        return r3_expected(s, (base, a, l, 'valid'), cfg, args)
    if op == 'r3_cert':
        base, specimen = t.split('|')
        if R3_CASES['certificates']['specimens'][specimen]['expected'] != 'as_valid':
            return None
        return r3_expected(s, (base, a, l, 'valid'), cfg, args)
    want = expected(s, ev, cfg)
    if want is None or op not in c1 or want == vars(s):
        return want
    consumed, uses = s.r3
    counts = dict(uses)
    counts[(op, l)] = counts.get((op, l), 0) + 1
    want = dict(want)
    want['r3'] = (tuple(sorted(set(consumed) | {r3_e_key(op, c1[op], l, s)}, key=repr)),
                  tuple(sorted(counts.items(), key=repr)))
    return want


def r3_assertions(s, ev, actual, want):
    op, a, l, t = ev
    bad = []
    if op in ('r3_variant', 'r3_cert'):
        full_same = (actual == s) if want is None else (vars(actual) == want)
        target = vars(s) if want is None else want
        protected_same = {k: v for k, v in vars(actual).items() if k != 'r3'} == {k: v for k, v in target.items() if k != 'r3'}
        if op == 'r3_variant' and not full_same:
            bad.append('r3_c1_variant')
        if op == 'r3_cert':
            if not full_same:
                bad.append('r3_c2_proof')
            if not protected_same:
                bad.append('r3_c2_state')
    elif t != 'valid' and R3_CASES['c3']['expected'].get(t) == 'refuse_no_change' and actual is not s and actual != s:
        bad.append('r3_c3_refusal')
    if actual.r3 is s.r3:
        return bad  # r3 component unchanged: single-use and key checks already held at s
    consumed, uses = actual.r3
    if any(count > 1 for _, count in uses):
        bad.append('r3_c1_single_use')
    c1 = R3_CASES['c1']['consumers']
    if not all(k[0] in c1 and k == r3_e_key(k[0], c1[k[0]], k[1], actual) for k in consumed):
        bad.append('r3_c1_key_authenticated')
    return bad


def r3_alphabet(cfg):
    """Static r3 events from the inventory; no state or guard is inspected."""
    n = cfg['legs']
    events = []
    for base, row in sorted(R3_CASES['c1']['consumers'].items()):
        if row['kind'] != cfg['kind'] or row.get('scope', cfg['scope']) != cfg['scope']:
            continue
        loci = {'origin': [cfg['origin']], 'execution': list(range(n)), 'all': list(range(n + 1))}[row['loci']]
        for a in (0, 1):
            for l in loci:
                for field in row['unbound_fields']:
                    events.append(('r3_variant', a, l, base + '|' + field))
    for base, row in sorted(R3_CASES['c2']['consumers'].items()):
        if row['kind'] != cfg['kind']:
            continue
        for a in (0, 1):
            for specimen in sorted(R3_CASES['certificates']['specimen_data'][row['roster']]):
                events.append(('r3_cert', a, cfg['origin'], base + '|' + specimen))
    return events


def r3_seal_explore(args, spec):
    """P14 terminal-seal race over the retained head projection (safety only)."""
    cfg = {k: v for k, v in vars(args).items() if not k.startswith('r3') and k != 'assertion'}
    n = args.legs
    cfg['origin'] = n if args.scope == 'TOKEN' else args.holder_locus
    cfg['imposed'] = False
    race = R3_CASES['slice_specific']['P14_terminal_seal_race']['defined']
    root = (State(trusted=not args.catastrophic, root_fence='retained_' + args.root_phase), False)
    ops = ['head_admit', 'origin_finality', 'head_promote', 'head_arrive', 'head_apply', 'head_ack']
    alphabet = [(op, a, l, 'valid') for op in ops for a in (0, 1) for l in range(n + 1)] + [('r3_seal', a, 0, 'valid') for a in (0, 1)]
    states = [root]
    ids = {root: 0}
    queue = collections.deque([0])
    parent = {}
    start = time.monotonic()
    edges = 0
    violation = None
    cut = False
    cells = collections.Counter()
    while queue:
        if time.monotonic() - start >= args.seconds:
            cut = True
            break
        sid = queue.popleft()
        st = states[sid]
        s, sealed = st
        if sealed:
            cells['sealed_with_pending' if s.pending_head else 'sealed_promoted_replicas_outstanding' if s.promoted and cfg['scope'] == 'TOKEN' and s.head_ack != (1 << n) - 1 else 'sealed_other'] += 1
        for ev in alphabet:
            op = ev[0]
            edges += 1
            new = r3_seal_step(st, ev, cfg, args.fault)
            if op == 'r3_seal':
                want = (s, True)
                name = 'r3_p14_seal_preserves'
            elif sealed and op in race['after_seal_refused_ops']:
                want = st
                name = 'r3_p14_seal_refuses'
            else:
                e = expected(s, ev, cfg)
                want = (s if e is None else State(**e), sealed)
                name = 'r3_p14_retained'
            if new != want and args.assertion in ('all', name):
                violation = dict(assertion=name, assertions=[name], sid=sid, event=ev, before=vars(s), sealed=sealed,
                                 actual=vars(new[0]), actual_sealed=new[1], expected=vars(want[0]), expected_sealed=want[1])
                break
            if new not in ids:
                if len(states) >= args.states:
                    cut = True
                    break
                ids[new] = len(states)
                states.append(new)
                parent[ids[new]] = (sid, ev)
                queue.append(ids[new])
        if violation or cut:
            break
    trace = []
    if violation:
        sid = violation.pop('sid')
        while sid:
            before, ev = parent[sid]
            trace.append(ev)
            sid = before
        trace.reverse()
        trace.append(violation['event'])
    result = dict(status='COUNTEREXAMPLE' if violation else 'INCOMPLETE' if cut else 'EXHAUSTED', states=len(states), edges=edges,
                  frontier=len(queue), race_cells=dict(cells), violation=violation, trace=trace, alphabet=len(alphabet),
                  seconds=time.monotonic() - start, configuration=cfg,
                  undefined=R3_CASES['slice_specific']['P14_terminal_seal_race']['undefined']['items'],
                  progress='not evaluated: a pending candidate after the seal is a legitimate imposed restriction (Part A L6881)')
    if violation:
        result['assertions'] = violation['assertions']
    return result

def expected(s,event,cfg):
    """Independent approved postcondition; None means unchanged, not unknown."""
    op,actor,locus,tag=event
    if tag!='valid':return None
    n=cfg['legs'];b=2**locus;u={}
    if cfg['kind']=='entry':
        if op=='base_repair' and locus==n and (cfg['defect'] or cfg['catastrophic']) and cfg['repair_unavailable'] is False:u={'repaired':True}
        elif op=='classifier_restore' and locus==n and s.repaired:u={'trusted':True}
        elif op=='enter_fail_safe' and locus==n and (s.trusted,cfg['blocked'])==(True,False):u={'entered':True}
        elif op=='apply_fail_safe' and locus!=n and s.entered:u={'fs_applied':s.fs_applied|b}
        elif op=='plane_ack' and locus!=n and s.fs_applied//b%2==1:u={'fs_ack':s.fs_ack|b}
        elif op=='assess_path' and s.trusted and (cfg['defect'] is False or locus!=cfg['defect_locus'] or s.repaired):u={'assessed':s.assessed|b}
    elif cfg['kind']=='release':
        if op=='base_repair' and locus==n and cfg['defect'] and cfg['repair_unavailable'] is False:u={'repaired':True}
        elif op=='commit_release' and locus==n and cfg['blocked'] is False and s.normal is False:u={'pending_release':True}
        elif op=='release_qualified' and locus==n and s.pending_release:u={'qualified':True}
        elif op=='assess_release' and (cfg['defect'] is False or locus!=cfg['defect_locus'] or s.repaired):u={'assessed':s.assessed|b}
        elif op=='ready_ack' and (s.pending_release,s.qualified)==(True,True) and s.assessed//b%2==1:u={'ready':s.ready|b}
        elif op=='authorize_normal' and locus==n and s.pending_release and s.qualified and s.ready==sum(2**i for i in range(n+1)):u={'normal':True,'active_release':'approved_repair_release','pending_release':False}
        elif op=='apply_normal' and locus!=n and s.normal and s.ready//b%2==1:u={'normal_applied':s.normal_applied|b}
        elif op=='normal_ack' and locus!=n and s.normal_applied//b%2==1:u={'normal_ack':s.normal_ack|b}
    else:
        if op=='head_admit' and locus==cfg['origin'] and cfg['imposed'] is False and (s.version,s.pending_head)==(0,False):u={'pending_head':True,'item':True}
        elif op=='origin_finality' and locus==cfg['origin'] and s.pending_head:u={'eligible':True}
        elif op=='head_promote' and locus==cfg['origin'] and (s.pending_head,s.item,s.eligible)==(True,True,True):
            mask={'lift':0,'equal':1,'add':3}[cfg['head_op']];u={'pending_head':False,'item':False,'promoted':True,'version':1,'mask':mask,'observation_count':1,'applied':b if cfg['scope']=='HOLDER' else s.applied}
        elif op=='head_arrive' and cfg['scope']=='TOKEN' and locus!=n and s.promoted:u={'arrived':s.arrived|b}
        elif op=='head_apply' and cfg['scope']=='TOKEN' and locus!=n and s.promoted and s.arrived//b%2==1:u={'applied':s.applied|b}
        elif op=='head_ack' and cfg['scope']=='TOKEN' and locus!=n and s.applied//b%2==1:u={'head_ack':s.head_ack|b}
    if not u:return None
    d=dict(vars(s));d.update(u);return d

def observation(s,event,cfg,fault):
    op,a,l,t=event;bit=1<<l
    if op not in ['retained_service','plane_denial','normal_contribution','head_gate']:return None
    if not r3_guards_pass(t,fault):return False if op!='head_gate' else 'denied_bad_context'
    if op=='retained_service':
        value=cfg['kind']=='entry' and s.trusted and bool(s.assessed&bit)
        if fault=='ack_implies_trust':value=cfg['kind']=='entry' and (bool(s.assessed&bit) or bool(s.fs_ack))
        return value
    if op=='plane_denial':
        return cfg['kind']=='entry' and (not s.trusted or (s.entered if l==cfg['legs'] else bool(s.fs_applied&bit)))
    if op=='normal_contribution':
        value=cfg['kind']=='release' and s.normal and (l==cfg['legs'] or bool(s.normal_applied&bit))
        if fault=='origin_implies_local_normal':value=cfg['kind']=='release' and s.normal
        return value
    if cfg['kind']!='head':return 'not_this_family'
    local=s.promoted if l==cfg['origin'] else bool(s.applied&bit) if cfg['scope']=='TOKEN' and l<cfg['legs'] else False
    if fault=='arrival_is_application' and cfg['scope']=='TOKEN' and l<cfg['legs']:local=bool(s.arrived&bit)
    if fault=='origin_is_application' and cfg['scope']=='TOKEN' and l<cfg['legs']:local=s.promoted
    return s.mask if local else 1

def expected_observation(s,event,cfg):
    op,a,l,t=event
    if op not in ['retained_service','plane_denial','normal_contribution','head_gate']:return None
    if t!='valid':return 'denied_bad_context' if op=='head_gate' else False
    bit=2**l
    if op=='retained_service':return cfg['kind']=='entry' and s.trusted is True and s.assessed//bit%2==1
    if op=='plane_denial':return cfg['kind']=='entry' and (s.trusted is False or (s.entered if l==cfg['legs'] else s.fs_applied//bit%2==1))
    if op=='normal_contribution':return cfg['kind']=='release' and s.normal is True and (l==cfg['legs'] or s.normal_applied//bit%2==1)
    if cfg['kind']!='head':return 'not_this_family'
    if l==cfg['origin']:return s.mask if s.promoted else 1
    if cfg['scope']=='TOKEN' and l<cfg['legs'] and s.applied//bit%2==1:return s.mask
    return 1

def progress(states,reverse,cfg,only):
    checks=[];failures=[];n=cfg['legs'];all_exec=(1<<n)-1;all_loci=(1<<(n+1))-1
    for actor in [0,1]:
        def assess(name,parts):
            details=[];first=None
            for label,relevant,goal in parts:
                seen={i for i,s in enumerate(states) if goal(s)};goals=len(seen);q=collections.deque(seen)
                while q:
                    for j in reverse[actor].get(q.popleft(),()):
                        if j not in seen:seen.add(j);q.append(j)
                relevant_ids=[i for i,s in enumerate(states) if relevant(s)];missing=[i for i in relevant_ids if i not in seen];details.append(dict(component=label,considered=len(relevant_ids),goals=goals,unreachable=len(missing)))
                if missing and first is None:first=(label,missing[0])
            enabled=not only or name in only;status='not_enabled' if not enabled else 'imposed_blocker_no_progress_claim' if cfg['imposed'] else 'counterexample' if first else 'satisfied';checks.append(dict(assertion=name,status=status,components=details))
            if enabled and first and not cfg['imposed']:failures.append(dict(assertion=name,component=first[0],sid=first[1],before=vars(states[first[1]])))
        if cfg['kind']=='entry':
            whole=lambda s:s.entered and s.fs_ack==all_exec and s.assessed==all_loci
            origin=[('own_classifier',lambda s:not s.trusted,lambda s:s.trusted),('own_plane_origin',lambda s:s.trusted,lambda s:s.entered),('own_retained_assessment',lambda s:s.trusted,lambda s:bool(s.assessed&(1<<n)))]
        elif cfg['kind']=='release':
            whole=lambda s:s.normal and s.normal_ack==all_exec
            origin=[('own_pending_target',lambda s:not s.normal,lambda s:s.pending_release or s.normal),('own_qualification',lambda s:s.pending_release,lambda s:s.qualified),('own_ready',lambda s:s.qualified,lambda s:bool(s.ready&(1<<n))),('own_normal_origin',lambda s:s.ready==all_loci,lambda s:s.normal)]
        else:
            whole=lambda s:s.promoted and (s.head_ack==all_exec if cfg['scope']=='TOKEN' else bool(s.applied&(1<<cfg['origin'])))
            origin=[('own_write',lambda s:s.version==0,lambda s:s.pending_head or s.promoted),('own_finality',lambda s:s.pending_head,lambda s:s.eligible),('own_promotion',lambda s:s.pending_head and s.eligible,lambda s:s.promoted)]
        assess(f'progress_action_{actor}',[('whole_action',lambda s:True,whole)])
        assess(f'progress_origin_{actor}',origin)
        for leg in range(n):
            bit=1<<leg
            if cfg['kind']=='entry':parts=[('own_plane_apply',lambda s:s.entered,lambda s:bool(s.fs_applied&bit)),('own_plane_ACK',lambda s:s.entered,lambda s:bool(s.fs_ack&bit)),('own_retained_assessment',lambda s:s.trusted,lambda s:bool(s.assessed&bit))]
            elif cfg['kind']=='release':parts=[('own_release_ready',lambda s:s.qualified,lambda s:bool(s.ready&bit)),('own_normal_apply',lambda s:s.normal,lambda s:bool(s.normal_applied&bit)),('own_normal_ACK',lambda s:s.normal,lambda s:bool(s.normal_ack&bit))]
            elif cfg['scope']=='TOKEN':parts=[('own_replica_arrival',lambda s:s.promoted,lambda s:bool(s.arrived&bit)),('own_head_apply',lambda s:s.promoted,lambda s:bool(s.applied&bit)),('own_head_ACK',lambda s:s.promoted,lambda s:bool(s.head_ack&bit))]
            elif leg==cfg['origin']:parts=[('own_holder_head',lambda s:s.pending_head and s.eligible,lambda s:bool(s.applied&bit))]
            else:continue
            assess(f'progress_{actor}_{leg}',parts)
    return checks,failures

def explore(args,spec):
    cfg={k:v for k,v in vars(args).items() if not k.startswith('r3') and k!='assertion'};n=args.legs;cfg['origin']=n if args.scope=='TOKEN' else args.holder_locus
    cfg['imposed']=args.blocked or (args.repair_unavailable and (args.defect or args.catastrophic)) or (args.kind=='head' and (args.sealed or (args.plane=='FAIL_SAFE' and args.head_op=='lift')))
    root=State(trusted=not args.catastrophic,entered=args.kind=='release',fs_applied=(1<<n)-1 if args.kind=='release' else 0,fs_ack=(1<<n)-1 if args.kind=='release' else 0,root_fence='retained_'+args.root_phase)
    if args.r3:root=R3State(**vars(root))
    states=[root];ids={root:0};queue=collections.deque([0]);parent={};depth=[0];reverse=[collections.defaultdict(set),collections.defaultdict(set)]
    only=set(args.only.split(',')) if args.only else set();alphabet=[(op,a,l,t) for op in spec['operations'] for a in [0,1] for l in range(n+1) for t in spec['tags'] if t not in ['foreignA','foreignB'] or l==args.foreign_leg]
    if args.r3:alphabet+=r3_alphabet(cfg)
    start=time.monotonic();expanded=0;edges=0;attempts=collections.Counter();closed=collections.Counter();violation=None;cut=False
    while queue:
        if time.monotonic()-start>=args.seconds:cut=True;break
        sid=queue.popleft();s=states[sid]
        done=s.entered and s.fs_ack==(1<<n)-1 and s.assessed==(1<<(n+1))-1 if args.kind=='entry' else s.normal and s.normal_ack==(1<<n)-1 if args.kind=='release' else s.promoted and (s.head_ack==(1<<n)-1 if args.scope=='TOKEN' else bool(s.applied&(1<<cfg['origin'])))
        if done:closed[depth[sid]]+=1
        for ev in alphabet:
            op,a,l,t=ev;edges+=1;attempts[t]+=1
            if args.r3:
                actual=r3_step(s,ev,cfg,args);want=r3_expected(s,ev,cfg,args);bad=[]
                if op not in ('r3_variant','r3_cert') and (not only or op in only):
                    if ((actual is not s and actual!=s) if want is None else vars(actual)!=want):bad.append(op)
                    elif observation(s,ev,cfg,args.fault)!=expected_observation(s,ev,cfg):bad.append(op)
                bad+=r3_assertions(s,ev,actual,want)
                if args.assertion!='all':bad=[x for x in bad if x==args.assertion]
                if bad:violation=dict(assertion=bad[0],assertions=sorted(set(bad)),sid=sid,event=ev,before=vars(s),actual=vars(actual),expected=vars(s) if want is None else want);break
            else:actual=candidate(s,ev,cfg,args.fault)
            if not args.r3 and (not only or op in only):
                want=expected(s,ev,cfg)
                if (actual!=s if want is None else vars(actual)!=want):violation=dict(assertion=op,sid=sid,event=ev,before=vars(s),actual=vars(actual),expected=vars(s) if want is None else want);break
                seen=observation(s,ev,cfg,args.fault);wanted=expected_observation(s,ev,cfg)
                if seen!=wanted:violation=dict(assertion=op,sid=sid,event=ev,before=vars(s),actual_observation=seen,expected_observation=wanted);break
            if actual not in ids:
                if len(states)>=args.states:cut=True;break
                ids[actual]=len(states);states.append(actual);depth.append(depth[sid]+1);parent[ids[actual]]=(sid,ev);queue.append(ids[actual])
            if t=='valid':reverse[a][ids[actual]].add(sid)
        if violation or cut:break
        expanded+=1
    checks=[];failures=[]
    if not violation and not cut:
        checks,failures=progress(states,reverse,cfg,only)
        if failures:violation=dict(failures[0])
    trace=[]
    if violation:
        sid=violation.pop('sid')
        while sid:
            before,ev=parent[sid];trace.append(ev);sid=before
        trace.reverse()
        if 'event' in violation:trace.append(violation['event'])
    if args.r3 and violation:violation.setdefault('assertions',[violation['assertion']])
    return dict(**({'assertions':violation['assertions']} if args.r3 and violation else {}),status='COUNTEREXAMPLE' if violation else 'INCOMPLETE' if cut else 'EXHAUSTED_BLOCKED' if cfg['imposed'] else 'EXHAUSTED',states=len(states),expanded=expanded,edges=edges,frontier=len(queue)+(1 if cut else 0),discovered_depth=max(depth),closed_state_depth=dict(closed),closed_definition='projection obligations only; no token reopening, mode support or release acceptance',violation=violation,trace=trace,progress=checks,progress_failures=failures,hostile_attempts=dict(attempts),alphabet=len(alphabet),configuration=cfg,seconds=time.monotonic()-start,represented='one exact action and conditional external source premises; entry, release and one head are separate projections',unrepresented=spec['unrepresented'])

def tables(args,spec,fields):
    rows=[];flags=[]
    def check(name,case,actual,want):
        rows.append(dict(assertion=name,case=case,actual=actual,expected=want))
        return want is not None and (not args.only or name in args.only.split(',')) and actual!=want
    for cause in ['classifier','evaluator','programme_authority']:
        for trustworthy,ng in itertools.product([False,True],repeat=2):
            actual=[not trustworthy,cause=='evaluator' and trustworthy and ng]
            if args.fault=='outage_is_global':actual[1]=ng and trustworthy
            want=[trustworthy is False,(cause,trustworthy,ng)==('evaluator',True,True)]
            if check('incident_kind',[cause,trustworthy,ng],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for path in spec['retained_classes']:
        for ack in [False,True]:
            for trust in ['unassessed','unaffected','repaired','defective']:
                for provenance,funding in itertools.product([False,True],repeat=2):
                    actual=trust in ['unaffected','repaired'] and provenance and funding
                    if args.fault=='plane_ACK_is_trust':actual=(ack or trust in ['unaffected','repaired']) and provenance and funding
                    want=all([trust in ('unaffected','repaired'),provenance,funding])
                    if check('retained_paths',[path,ack,trust,provenance,funding],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for blocked in ['none','forbidden_admin','pre_forward_owner','restricted_fixed_step','root_fence']:
        for required,lawful_path in itertools.product([False,True],repeat=2):
            actual='unsupported_conditional_cycle' if blocked!='none' and required and not lawful_path else 'conditional_lawful_path' if blocked!='none' and required else 'readiness_independent_pending'
            if args.fault=='pending_is_universal_drain' and blocked!='none' and not required:actual='unsupported_conditional_cycle'
            want={False:'readiness_independent_pending',True:'conditional_lawful_path' if lawful_path else 'unsupported_conditional_cycle'}[blocked!='none' and required]
            if check('repair_dependencies',[blocked,required,lawful_path],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for op in ['add','equal','lift']:
        for plane in ['NORMAL','FAIL_SAFE']:
            for sealed in [False,True]:
                for authority in ['lawful_scoped','PA_only','EA_only','shared_keys','cross_scope']:
                    for predecessor,empty in itertools.product([False,True],repeat=2):
                        actual=not sealed and predecessor and empty and ((op!='lift' and authority in ['lawful_scoped','EA_only']) or (op=='lift' and authority=='lawful_scoped' and plane=='NORMAL'))
                        if args.fault=='EA_lifts' and op=='lift':actual=not sealed and predecessor and empty and authority=='EA_only' and plane=='NORMAL'
                        want=sealed is False and predecessor and empty and authority in (['lawful_scoped'] if op=='lift' else ['lawful_scoped','EA_only']) and (op!='lift' or plane=='NORMAL')
                        if check('head_authority',[op,plane,sealed,authority,predecessor,empty],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    token=['TOKEN_FORWARD_VALUE','TOKEN_ADMINISTRATIVE_TRANSFER','TOKEN_SUPPLY_INCREASE','TOKEN_SUPPLY_DECREASE','TOKEN_METADATA_MUTATION','TOKEN_ROLE_OR_CONFIG_MUTATION'];holder=['HOLDER_SEND','HOLDER_RECEIVE','HOLDER_ADMINISTRATIVE_TRANSFER']
    for scope in ['TOKEN','HOLDER']:
        for bit in token+holder+['UNKNOWN_RESERVED']:
            actual=bit in (token if scope=='TOKEN' else holder)
            if args.fault=='mixed_scope_bits':actual=bit!='UNKNOWN_RESERVED'
            want=(scope=='TOKEN' and bit in token) or (scope=='HOLDER' and bit in holder)
            if check('head_scope',[scope,bit],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for item,finalized,predecessor,unique in itertools.product([False,True],repeat=4):
        actual=item and finalized and predecessor and unique
        if args.fault=='reference_is_finality':actual=item and predecessor and unique
        want=(item,finalized,predecessor,unique)==(True,True,True,True)
        if check('promotion_eligibility',[item,finalized,predecessor,unique],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for promotion,dependent,replaced in itertools.product([False,True],repeat=3):
        actual=[promotion and not replaced,promotion and dependent and not replaced]
        if args.fault=='dependent_survives':actual[1]=promotion and dependent
        want=[False,False] if replaced or not promotion else [True,dependent]
        if check('atomic_rollback',[promotion,dependent,replaced],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for d08 in ['UNKNOWN','externally_admitted','explicitly_unsupported']:
        for ng,qualified,meta,shards,identity,profile in itertools.product([False,True],repeat=6):
            actual=ng and qualified and meta and shards and identity and profile and d08=='externally_admitted'
            want=all([ng,qualified,meta,shards,identity,profile,d08=='externally_admitted'])
            if d08=='UNKNOWN':flags.append(dict(flag=spec['unspecified']['support'],case=['release',ng,qualified,meta,shards,identity,profile],actual=actual,expected=None));want=None
            if args.fault=='release_without_meta' and d08=='externally_admitted':actual=ng and qualified and shards and identity and profile
            if check('release_barrier',[d08,ng,qualified,meta,shards,identity,profile],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for support in ['UNKNOWN','externally_admitted','explicitly_unsupported']:
        for preserve,closed,technical_only,signer in itertools.product([False,True],repeat=4):
            actual=support=='externally_admitted' and preserve and closed and technical_only
            want=(support,preserve,closed,technical_only)==('externally_admitted',True,True,True)
            if support=='UNKNOWN':flags.append(dict(flag=spec['unspecified']['support'],case=['unsafe_referenced','unrelated_older','different_repair',preserve,closed,technical_only,signer],actual=actual,expected=None));want=None
            if args.fault=='drop_required_meaning' and support=='externally_admitted':actual=closed and technical_only
            if check('interpretation_preservation',[support,preserve,closed,technical_only,signer],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for op in ['add','equal','lift']:
        for phase in ['pending','origin_final','replica_arrived']:
            for plane in ['NORMAL','FAIL_SAFE']:
                for sealed in [False,True]:
                    if sealed or (plane=='FAIL_SAFE' and op=='lift'):
                        flags.append(dict(flag=spec['unspecified']['ordering'],case=[op,phase,plane,sealed],actual='retain_pending' if args.unknown_variant=='A' else 'other_proposed_disposition',expected=None))
    for already_exported in [False,True]:
        for class_name in ['ordinary_admin','restriction_blocked_fixed_step']:
            flags.append(dict(flag=spec['unspecified']['export'],case=[class_name,'FAIL_SAFE',already_exported],actual=args.unknown_variant=='A',expected=None))
    for facet in ['commitment_preimage','state_representation','atomic_activation_boundary']:
        flags.append(dict(flag=spec['unspecified']['release'],case=[facet],actual=None,expected=None))
    for cls in ['settlement','committed_receipt','pending_value','ordinary_admin','additive','recovery','closed_migration','forward_only','release_preparation','narrow_lift','open']:
        for class_legal,started,fixed,closed,no_value,no_lift,restrictions in itertools.product([False,True],repeat=7):
            actual=class_legal and (cls in ['settlement','committed_receipt','release_preparation','additive'] or cls=='recovery' and no_value and no_lift and restrictions or cls=='closed_migration' and closed and no_value and no_lift and restrictions or cls=='forward_only' and started and fixed and closed and no_value and no_lift and restrictions)
            if args.fault=='blanket_forward_only' and cls=='forward_only':actual=class_legal and started
            needed={'settlement':[class_legal],'committed_receipt':[class_legal],'release_preparation':[class_legal],'additive':[class_legal],'recovery':[class_legal,no_value,no_lift,restrictions],'closed_migration':[class_legal,closed,no_value,no_lift,restrictions],'forward_only':[class_legal,started,fixed,closed,no_value,no_lift,restrictions]}.get(cls,[False])
            want=all(needed)
            if check('fail_safe_classes',[cls,class_legal,started,fixed,closed,no_value,no_lift,restrictions],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for locus in spec['domain_loci']:
        for tag in ['valid','foreignA','foreignB','zero_domain','missing_domain','wrong_purpose']:
            actual=tag=='valid'
            if args.fault=='domain_omitted' and tag=='foreignA':actual=True
            if check('domain_consumers',[locus,tag],actual,tag=='valid'):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    tokens={
      'Q-L566':['historical C2','G8','historical B3','cannot set ACK or clear fence','G7'],
      'Q-L1554':['producer','trigger','eligibility','identity','funding','persistent progress','idempotency','before each','AR-13 OPEN'],
      'Q-L1555':['emergency head','plane','release','root-fence','family','instance','phase','predecessor','dependency','required set','key','codec','KAT','G3 OPEN'],
      'Q-L1571':['Own Appendix H introduction','bounded assessment','not current protocol rules','not construction or execution evidence','own operative consumer','do not import descendant H1/H3'],
      'Q-L1575':['Own H2 recommendation INFERRED','propagation window','ACK identities','in-flight value/admin outcomes','release barriers','delay reorder restart overlap','Advisory','not a foreign RA-06'],
      'Q-L1601':['Own J.3','D16 authority','ordinary equivalence','candidate identity','CEB propagation','D04/D08 deadlines','register-local references','edition status','not native qualification or G-preamble']}
    for binding,words in tokens.items():
        text=fields[binding];controls=[('positive',text,True),('erased','',False),('foreign','Generic G7 or RA-06 provenance field.',False)]+[('erase_'+w,text.replace(w,''),False) for w in words]
        for label,body,want in controls:
            actual=all(w in body for w in words)
            if args.fault=='ignore_field_erasure' and label=='erased':actual=True
            if check('first_consumers',[binding,label],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    return dict(status='CHECKED_CASES',counts=dict(collections.Counter(r['assertion'] for r in rows)),rows=rows,unspecified=flags,limitations='decoded conditions only; unknown D04/D08/order/export/AR-14 cells have no expected value; domain table is not native crypto proof')

def main():
    p=argparse.ArgumentParser();p.add_argument('--spec',required=True);p.add_argument('--fields',required=True);p.add_argument('--mode',choices=['graph','tables','r3certs','r3seal'],default='graph')
    p.add_argument('--kind',choices=['entry','release','head'],default='entry');p.add_argument('--construction',choices=['conditional','UNKNOWN']);p.add_argument('--support',choices=['externally-admitted'])
    p.add_argument('--legs',type=int,choices=[1,2,3],default=1);p.add_argument('--foreign-leg',type=int,default=0);p.add_argument('--scope',choices=['TOKEN','HOLDER'],default='TOKEN');p.add_argument('--holder-locus',type=int,default=0)
    p.add_argument('--head-op',choices=['add','equal','lift'],default='add');p.add_argument('--plane',choices=['NORMAL','FAIL_SAFE'],default='NORMAL');p.add_argument('--sealed',action='store_true');p.add_argument('--blocked',action='store_true')
    p.add_argument('--root-phase',choices=['installing','target_ready','switched','clearing'],default='installing')
    p.add_argument('--catastrophic',action='store_true');p.add_argument('--defect',action='store_true');p.add_argument('--defect-locus',type=int,default=0);p.add_argument('--repair-unavailable',action='store_true');p.add_argument('--retained-class',choices=['settlement','refund','receipt_ACK','promotion','bounded_recovery','replication','release_readiness'])
    p.add_argument('--seconds',type=float,default=120);p.add_argument('--states',type=int,default=250000);p.add_argument('--fault',default='none');p.add_argument('--only',default='');p.add_argument('--unknown-variant',choices=['A','B'],default='A');p.add_argument('--r3',action='store_true');p.add_argument('--r3-cases');p.add_argument('--assertion',default='all');args=p.parse_args()
    if (args.r3 or args.mode in ('r3certs','r3seal')) and not args.r3_cases:p.error('--r3-cases required')
    if args.r3_cases:R3_CASES.update(r3_load_cases(args.r3_cases))
    if args.assertion!='all' and not (args.r3 or args.mode=='r3seal'):p.error('--assertion selects r3 assertions only')
    if args.mode=='r3seal' and (args.kind!='head' or args.sealed or args.blocked or (args.plane=='FAIL_SAFE' and args.head_op=='lift')):p.error('r3seal needs an unsealed, unblocked head projection')
    if not 0<=args.foreign_leg<=args.legs or not 0<=args.defect_locus<=args.legs or not 0<=args.holder_locus<args.legs:p.error('locus outside own configured set')
    if args.catastrophic and args.kind!='entry':p.error('classifier repair belongs to entry projection')
    imposed=args.blocked or (args.repair_unavailable and (args.defect or args.catastrophic)) or (args.kind=='head' and (args.sealed or (args.plane=='FAIL_SAFE' and args.head_op=='lift')))
    cap=900 if args.mode=='graph' and args.legs==3 and args.fault=='none' and not imposed else 120
    if not 0<args.seconds<=cap or not 0<args.states<=250000:p.error('owner cap exceeded')
    if args.mode in ('graph','r3seal') and args.construction!='conditional':p.error('explicit conditional external construction premise required; no native construction default')
    if args.mode=='graph' and args.kind=='release' and not args.support:p.error('explicit externally-admitted D08 premise required; no constructed support value')
    if args.mode=='graph' and args.kind=='entry' and not args.retained_class:p.error('one explicit retained class required')
    spec=json.loads(Path(args.spec).read_text());fields=json.loads(Path(args.fields).read_text())
    if args.mode=='r3certs':result=r3_certificate_table(R3_CASES,args.fault)
    elif args.mode=='r3seal':result=r3_seal_explore(args,spec)
    else:result=explore(args,spec) if args.mode=='graph' else tables(args,spec,fields)
    result.update(arguments=vars(args),checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),spec_sha256=hashlib.sha256(Path(args.spec).read_bytes()).hexdigest(),fields_sha256=hashlib.sha256(Path(args.fields).read_bytes()).hexdigest(),bounds=spec['bounds'])
    if args.r3_cases:result['r3_cases_sha256']=hashlib.sha256(Path(args.r3_cases).read_bytes()).hexdigest()
    print(json.dumps(result,sort_keys=True,ensure_ascii=False));return 1 if result['status']=='COUNTEREXAMPLE' else 2 if result['status']=='INCOMPLETE' else 0
if __name__=='__main__':raise SystemExit(main())
