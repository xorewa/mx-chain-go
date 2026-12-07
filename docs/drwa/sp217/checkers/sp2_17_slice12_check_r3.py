#!/usr/bin/env python3
"""S12 decoded contracts, offline standard-library finite analysis only.

EXPECTATIONS.json precedes this file. Integers/bitmaps/strings are experimental
projection fields, not native keys, codecs, profile values, timeouts or roles.
Graph/reachability method extends S10 r2/S11; no old execution credit is used.

r3 (7 Dec 2026): byte copy of the retained checker
qualification/tools/sec05/sp2_17_slice12_check.py (SHA-256
4c744a6992d4ca09e4d4d875af8a5ed38a1296786ff5f3d87d5ae335e88d2ddb) extended with
executable defensive cases from evidence/f_lanes/SP2-17_HOSTILE_ADEQUACY_REVIEW.md:
C-1 unauthenticated-field variants, C-2 certificate/proof specimens, C-3 guarded
hostile tags, C-4 block replacement after the recovery start, and the S12
compromised-authority and stale-replay-after-rollback cases.
C-3 is unconditional: candidate() and observation() no longer refuse a
non-valid tag by `if t!='valid'`; each tag's evidence record passes a named guard
(r3_evidence_admitted), each guard removable by fault r3_skip_guard_<guard>.
Without other faults the guards refuse every hostile tag, so retained outputs are
unchanged (shown by retained reproduction). Without --r3 explore() and the
expected relation are the retained ones. With --r3 --r3-cases PATH, explore_r3()
runs the extended graph; --mode r3certs runs the bounded proof-admission table.
Expected r3 outcomes come from the cases JSON and expected_step(), never from
candidate()/step().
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
    phase: str = 'idle'
    authorized: bool = False
    possession: bool = False
    canonical: bool = False
    lrc: str = 'OPEN'
    origin: str = 'OPEN'
    outcome: str = 'completed'
    owner: str = 'none'
    target: str = 'fixed_successor'
    fence_origin: bool = False
    fenced: int = 0
    fence_ack: int = 0
    quiet: int = 0
    body: int = 0
    ready: int = 0
    pointer: str = 'old'
    local_current: int = 0
    current_ack: int = 0
    cleared: int = 0
    clear_ack: int = 0
    pending: bool = True
    old_attest: int = 0
    fresh: int = 0
    programme_binding: str = 'old_binding'
    terminal: str = 'same_terminal_semantics'
    sink: str = 'same_frozen_origin'
    policy: str = 'same_policy'
    token_state: str = 'same_supply_positions'
    unrelated: bool = False
    identity: str = 'exact_transition'


# ===== r3 C-3 evidence guard (transition side; replaces `if t!='valid'`) =====
# Each hostile tag is an evidence record differing from valid evidence in one
# attribute; the guard checks every attribute. Removing one check (fault
# r3_skip_guard_<name>) lets exactly the tags failing only that check proceed.
R3_VALID_EVIDENCE = {'domain': 'drwa', 'purpose': 'exact', 'owner': 'exact', 'target': 'exact', 'hash': 'exact',
                     'phase': 'exact', 'generation': 'current', 'final': True, 'read': 'ok', 'ack': True,
                     'funding': True, 'certifier': 'independent'}
R3_TAG_EVIDENCE = {
    'foreignA': {'domain': 'foreignA'}, 'foreignB': {'domain': 'foreignB'}, 'zero_domain': {'domain': 'zero'},
    'missing_domain': {'domain': None}, 'wrong_purpose': {'purpose': 'other'}, 'wrong_owner': {'owner': 'other'},
    'wrong_target': {'target': 'other'}, 'wrong_hash': {'hash': 'other'}, 'wrong_phase': {'phase': 'other'},
    'old_generation': {'generation': 'old'}, 'nonfinal': {'final': False}, 'read_error': {'read': 'error'},
    'storage_not_found': {'read': 'not_found'}, 'committed_missing_result': {'read': 'missing_result'},
    'unreadable_record': {'read': 'unreadable'}, 'missing_ack': {'ack': False}, 'missing_funding': {'funding': False},
    'self_certificate': {'certifier': 'self'}}
R3_C3_FAULTS = tuple('r3_skip_guard_' + g for g in ('domain', 'purpose', 'owner', 'target', 'hash', 'phase',
                                                      'generation', 'finality', 'read', 'ack', 'funding', 'certifier'))


R3_EVIDENCE_RECORDS = {tag: dict(R3_VALID_EVIDENCE, **bad) for tag, bad in R3_TAG_EVIDENCE.items()}
R3_EVIDENCE_RECORDS['valid'] = dict(R3_VALID_EVIDENCE)


def r3_evidence_admitted(tag, fault):
    ev = R3_EVIDENCE_RECORDS.get(tag)
    if ev is None:
        return False
    checks = (('domain', ev['domain'] == 'drwa'), ('purpose', ev['purpose'] == 'exact'),
              ('owner', ev['owner'] == 'exact'), ('target', ev['target'] == 'exact'),
              ('hash', ev['hash'] == 'exact'), ('phase', ev['phase'] == 'exact'),
              ('generation', ev['generation'] == 'current'), ('finality', ev['final'] is True),
              ('read', ev['read'] == 'ok'), ('ack', ev['ack'] is True), ('funding', ev['funding'] is True),
              ('certifier', ev['certifier'] == 'independent'))
    for name, ok in checks:
        if not ok and fault != 'r3_skip_guard_' + name:
            return False
    return True


def candidate(s,event,cfg,fault):
    """Executable candidate, independent of oracle/reference helpers."""
    op,a,l,t=event;n=cfg['legs'];all_exec=(1<<n)-1;all_loci=(1<<(n+1))-1;b=1<<l
    if fault=='foreign_'+op and t=='foreignA':t='valid'
    if fault=='read_'+op and t in ['read_error','storage_not_found','committed_missing_result','unreadable_record','missing_ack']:t='valid'
    if fault=='attest_old_generation' and op=='attest' and t=='old_generation':t='valid'
    if t!='valid':
        if not r3_evidence_admitted(t,fault):return s
        t='valid'
    if fault==f'stall_{a}_{l}' and op=='fence_ack':return s
    if fault==f'stall_body_{a}_{l}' and op=='target_ready':return s
    if fault==f'stall_refresh_{a}_{l}' and op=='attest':return s
    if fault==f'stall_meta_{a}' and op=='start':return s
    if fault==f'stall_meta_quiet_{a}' and op=='quiescence' and l==n:return s
    if fault==f'stall_meta_refresh_{a}' and op=='attest' and l==n:return s
    if fault=='identity_'+op:return dataclasses.replace(s,identity='lost_transition')
    if op=='successor_proof' and l==n:
        return dataclasses.replace(s,possession=True,programme_binding='new_binding' if fault=='pop_appoints' else s.programme_binding)
    if op=='authorize' and l==n and not cfg['blocked']:
        return dataclasses.replace(s,authorized=True)
    if op=='canonicalize_target' and l==n and s.authorized and s.possession:
        return dataclasses.replace(s,canonical=True)
    if op=='start' and l==n and s.phase=='idle' and s.authorized and s.possession and s.canonical and s.owner=='none' and not cfg['blocked']:
        lrc=s.lrc if cfg['kind']=='root' or s.lrc in ['WIND_DOWN','WIND_DOWN_SEALED'] else 'REQUALIFYING'
        return dataclasses.replace(s,phase='fencing',fence_origin=True,owner='exact_recovery_action',lrc=lrc)
    if op=='fence_install' and l<n and s.phase=='fencing':return dataclasses.replace(s,fenced=s.fenced|b)
    if op=='fence_ack' and l<n and s.phase=='fencing' and (s.fenced&b or fault=='ack_without_fence'):return dataclasses.replace(s,fence_ack=s.fence_ack|b)
    if op=='finish_pinned_effect' and s.pending and (l==cfg['effect_locus'] or fault=='finish_wrong_locus'):return dataclasses.replace(s,pending=False)
    if op=='quiescence' and cfg['kind']=='programme' and s.phase=='fencing' and s.fence_ack==all_exec and (l!=cfg['effect_locus'] or not s.pending or fault=='quiesce_pending'):return dataclasses.replace(s,quiet=s.quiet|b)
    if op=='prepare' and l==n and s.phase=='fencing' and s.fence_ack==all_exec and (cfg['kind']=='root' or s.quiet==all_loci):return dataclasses.replace(s,phase='prepared')
    if op=='body_install' and l<n and s.phase=='prepared' and s.canonical:return dataclasses.replace(s,body=s.body|b)
    if op=='target_ready' and l<n and s.phase=='prepared' and (s.body&b or fault=='ready_without_body'):return dataclasses.replace(s,ready=s.ready|b)
    if op=='switch' and l==n and s.phase=='prepared' and (s.ready==all_exec or fault=='early_switch'):
        return dataclasses.replace(s,phase='current',pointer='new',programme_binding='new_binding' if cfg['kind']=='programme' else s.programme_binding,
            old_attest=s.old_attest if cfg['kind']=='root' or fault=='retain_old_attest' else 0,fresh=s.fresh if cfg['kind']=='root' else 0)
    if op=='pointer_install' and l<n and s.phase=='current' and s.body&b:return dataclasses.replace(s,local_current=s.local_current|b)
    if op=='current_ack' and l<n and s.phase=='current' and s.local_current&b:return dataclasses.replace(s,current_ack=s.current_ack|b)
    if op=='clear' and l==n and s.phase=='current' and (s.current_ack==all_exec or fault=='early_clear'):return dataclasses.replace(s,phase='clearing',fence_origin=False)
    if op=='clear_install' and l<n and s.phase=='clearing':return dataclasses.replace(s,cleared=s.cleared|b)
    if op=='clear_ack' and l<n and s.phase=='clearing' and s.cleared&b:return dataclasses.replace(s,clear_ack=s.clear_ack|b)
    if op=='complete' and l==n and s.phase=='clearing' and s.clear_ack==all_exec:return dataclasses.replace(s,phase='done',owner='none')
    if op=='attest' and cfg['kind']=='programme' and cfg['source']=='WIND_DOWN_SEALED' and s.phase=='done' and not s.pending and s.cleared==all_exec:return dataclasses.replace(s,fresh=s.fresh|b)
    if op=='unrelated_restriction':return dataclasses.replace(s,unrelated=not s.unrelated)
    if op=='competing_plan' and fault=='second_prepared':return dataclasses.replace(s,owner='foreign_owner',target='foreign_target')
    if op=='forbidden_semantics' and fault=='sink_rotation':return dataclasses.replace(s,sink='other_origin')
    if op=='reopen' and fault=='recovery_reopens' and s.phase=='done':return dataclasses.replace(s,lrc='OPEN')
    if op=='alert' and fault=='alert_clears':return dataclasses.replace(s,fence_origin=False,cleared=all_exec)
    return s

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


# ===== r3 S12 defensive extension: transition side (never called by expected_step) =====
R3_CASES = {}


@dataclasses.dataclass(frozen=True)
class R3State(State):
    # (replay keys, applied-effect counters [start, switch, current_ack@0..2],
    #  pre-start snapshot or None, rolled). After a rollback every fence/current/
    #  clear ACK item of the replaced (old) generation may be re-presented.
    r3: tuple = ((), (0, 0, 0, 0, 0), None, False)


R3_BASE_FIELDS = tuple(f.name for f in dataclasses.fields(State))
R3_ACK_FIELDS = ('fence_ack', 'current_ack', 'clear_ack')
R3_CERT_ROSTER = {'successor_proof': 'authority', 'authorize': 'authority',
                  'canonicalize_target': 'consensus', 'current_ack': 'consensus'}
R3_C1_FAULTS = ('r3_key_from_unbound', 'r3_skip_duplicate_check')
R3_C4_FAULTS = ('r3_rollback_keeps_key', 'r3_rollback_keeps_effect')
R3_S12_FAULTS = ('r3_accept_stale_ack', 'r3_successor_self_authorizes', 'r3_slot_double_count', 'r3_predecessor_sole_veto')
R3_ASSERTIONS = ('r3_c1_variant', 'r3_c1_single_use', 'r3_c1_key_authenticated', 'r3_c2_proof', 'r3_c2_state',
                 'r3_c4_rollback', 'r3_c4_rollback_once', 'r3_c4_reconsume', 'r3_s12_stale_replay',
                 'r3_s12_authority', 'r3_s12_not_sole_veto')


def r3_meta_consumer(op):
    return op in ('start', 'switch')


def r3_alphabet(cfg, c1_consumer=None):
    """Static r3 events; no state or guard is inspected."""
    n = cfg['legs']
    ev = []
    for base, row in sorted(R3_CASES['c1']['consumers'].items()):
        if c1_consumer and base != c1_consumer:
            continue
        legs = (n,) if row['leg'] == 'meta' else tuple(range(n))
        for a in (0, 1):
            for l in legs:
                for field in row['unbound_fields']:
                    ev.append(('r3_variant', a, l, base + '|' + field))
    for base, row in sorted(R3_CASES['c2']['consumers'].items()):
        legs = (n,) if row['leg'] == 'meta' else tuple(range(n))
        for a in (0, 1):
            for l in legs:
                for specimen in sorted(R3_CASES['certificates']['specimen_data'][row['roster']]):
                    ev.append(('r3_cert', a, l, base + '|' + specimen))
    for a in (0, 1):
        for kind in sorted(R3_CASES['slice_specific']['authority']['specimens']):
            ev.append(('r3_authority', a, n, kind))
    for l in range(n):
        for kind in R3_ACK_FIELDS:
            ev.append(('r3_stale_ack', 0, l, kind))
    ev.append(('r3_rollback', 0, n, 'r3'))
    return ev


def r3_key(base, s, l, field, fault):
    """Consumption key from authenticated identity only."""
    key = (base, s.identity) if r3_meta_consumer(base) else (base, s.identity, l)
    return key + (field,) if fault == 'r3_key_from_unbound' else key


def r3_applies(op, l, cfg):
    if op in ('start', 'switch'):
        return l == cfg['legs']
    return op == 'current_ack' and l < cfg['legs']


def r3_consumed_now(base, s, l):
    if base == 'start':
        return s.phase != 'idle'
    if base == 'switch':
        return s.pointer == 'new'
    return bool(s.current_ack & (1 << l))


def r3_counter(base, l):
    return {'start': 0, 'switch': 1}.get(base, 2 + l)


def r3_union(keys, key):
    return tuple(sorted(set(keys) | {key}, key=repr))


def r3_bump(counts, i):
    return counts[:i] + (counts[i] + 1,) + counts[i + 1:]


def r3_consume(s, event, cfg, args, field):
    """Retained candidate step plus the key guard and replay/effect recording."""
    op, a, l, t = event
    keys, counts, snap, rolled = s.r3
    if op == 'authorize' and t == 'valid' and args.r3_predecessor_unavailable and args.fault == 'r3_predecessor_sole_veto':
        return s, 'refused'
    consumer = t == 'valid' and r3_applies(op, l, cfg)
    if consumer and r3_key(op, s, l, field, args.fault) in keys and args.fault != 'r3_skip_duplicate_check':
        return s, 'unchanged'  # authenticated duplicate: no write
    out = candidate(s, event, cfg, args.fault)
    if consumer and not r3_consumed_now(op, s, l) and r3_consumed_now(op, out, l):
        if op == 'start' and not rolled and snap is None:
            snap = (tuple(getattr(s, f) for f in R3_BASE_FIELDS), keys, counts)
        out = dataclasses.replace(out, r3=(r3_union(keys, r3_key(op, s, l, field, args.fault)),
                                           r3_bump(counts, r3_counter(op, l)), snap, rolled))
    return out, 'applied' if out != s else 'unchanged'


def r3_authority_admitted(spec, fault):
    if spec['signer_set'] == 'successor' and fault != 'r3_successor_self_authorizes':
        return False
    if not spec['slots_distinct'] and fault != 'r3_slot_double_count':
        return False
    return True


def step(s, event, cfg, args):
    op, a, l, t = event
    f = args.fault
    keys, counts, snap, rolled = s.r3
    if op == 'r3_variant':
        base, field = t.split('|')
        key = r3_key(base, s, l, field, f)
        if key in keys and f != 'r3_skip_duplicate_check':
            return s, 'refused'
        if r3_consumed_now(base, s, l):
            # Key lookup missed although the authenticated item was consumed:
            # the consumer records a fresh item and applies its effect again.
            return dataclasses.replace(s, r3=(r3_union(keys, key), r3_bump(counts, r3_counter(base, l)), snap, rolled)), 'second_consumption'
        return r3_consume(s, (base, a, l, 'valid'), cfg, args, field)
    if op == 'r3_cert':
        base, specimen = t.split('|')
        roster_name = R3_CERT_ROSTER[base]
        roster = R3_CASES['certificates']['rosters'][roster_name]
        cert = R3_CASES['certificates']['specimen_data'][roster_name][specimen]
        if not r3_admit(cert, roster, roster_name == 'consensus', f):
            return s, 'refused'
        return r3_consume(s, (base, a, l, 'valid'), cfg, args, None)
    if op == 'r3_authority':
        spec = R3_CASES['slice_specific']['authority']['specimens'][t]
        if not r3_authority_admitted(spec, f):
            return s, 'refused'
        return r3_consume(s, ('authorize', a, l, 'valid'), cfg, args, None)
    if op == 'r3_stale_ack':
        if not rolled:
            return s, 'none'
        item_branch, current_branch = 0, 1  # item from the replaced (old) generation
        if item_branch != current_branch and f != 'r3_accept_stale_ack':
            return s, 'refused'
        return dataclasses.replace(s, **{t: getattr(s, t) | (1 << l)}), 'applied'
    if op == 'r3_rollback':
        if snap is None or rolled:
            return s, 'unchanged'
        base_fields, snap_keys, snap_counts = snap
        restored = R3State(**dict(zip(R3_BASE_FIELDS, base_fields)))
        return dataclasses.replace(restored, r3=(keys if f == 'r3_rollback_keeps_key' else snap_keys,
                                                 counts if f == 'r3_rollback_keeps_effect' else snap_counts,
                                                 None, True)), 'rolled_back'
    return r3_consume(s, event, cfg, args, None)


def expected(s,event,cfg):
    """Independent source postcondition. No candidate/probe guard/update call."""
    op,a,l,t=event;d=dict(vars(s));n=cfg['legs'];required=sum(2**i for i in range(n));loci=sum(2**i for i in range(n+1));bit=2**l;u={}
    if t!='valid':return d
    if op=='successor_proof':
        if l==n:u={'possession':True}
    elif op=='authorize':
        if l==n and cfg['blocked'] is False:u={'authorized':True}
    elif op=='canonicalize_target':
        if l==n and (s.authorized,s.possession)==(True,True):u={'canonical':True}
    elif op=='start':
        if l==n and s.phase=='idle' and (s.authorized,s.possession,s.canonical,s.owner,cfg['blocked'])==(True,True,True,'none',False):
            target_lrc=s.lrc if cfg['kind']=='root' or s.lrc in ['WIND_DOWN','WIND_DOWN_SEALED'] else 'REQUALIFYING'
            u={'phase':'fencing','fence_origin':True,'owner':'exact_recovery_action','lrc':target_lrc}
    elif op=='fence_install':
        if l!=n and s.phase=='fencing':u={'fenced':s.fenced|bit}
    elif op=='fence_ack':
        if l!=n and s.phase=='fencing' and (s.fenced//bit)%2:u={'fence_ack':s.fence_ack|bit}
    elif op=='finish_pinned_effect':
        if s.pending and l==cfg['effect_locus']:u={'pending':False}
    elif op=='quiescence':
        if cfg['kind']=='programme' and s.phase=='fencing' and s.fence_ack==required and (l!=cfg['effect_locus'] or s.pending is False):u={'quiet':s.quiet|bit}
    elif op=='prepare':
        if l==n and s.phase=='fencing' and s.fence_ack==required and (cfg['kind']=='root' or s.quiet==loci):u={'phase':'prepared'}
    elif op=='body_install':
        if l!=n and s.phase=='prepared' and s.canonical:u={'body':s.body|bit}
    elif op=='target_ready':
        if l!=n and s.phase=='prepared' and (s.body//bit)%2:u={'ready':s.ready|bit}
    elif op=='switch':
        if l==n and s.phase=='prepared' and s.ready==required:u={'phase':'current','pointer':'new','programme_binding':'new_binding' if cfg['kind']=='programme' else s.programme_binding,'old_attest':s.old_attest if cfg['kind']=='root' else 0,'fresh':s.fresh if cfg['kind']=='root' else 0}
    elif op=='pointer_install':
        if l!=n and s.phase=='current' and (s.body//bit)%2:u={'local_current':s.local_current|bit}
    elif op=='current_ack':
        if l!=n and s.phase=='current' and (s.local_current//bit)%2:u={'current_ack':s.current_ack|bit}
    elif op=='clear':
        if l==n and s.phase=='current' and s.current_ack==required:u={'phase':'clearing','fence_origin':False}
    elif op=='clear_install':
        if l!=n and s.phase=='clearing':u={'cleared':s.cleared|bit}
    elif op=='clear_ack':
        if l!=n and s.phase=='clearing' and (s.cleared//bit)%2:u={'clear_ack':s.clear_ack|bit}
    elif op=='complete':
        if l==n and s.phase=='clearing' and s.clear_ack==required:u={'phase':'done','owner':'none'}
    elif op=='attest':
        if cfg['kind']=='programme' and cfg['source']=='WIND_DOWN_SEALED' and s.phase=='done' and not s.pending and s.cleared==required:u={'fresh':s.fresh|bit}
    elif op=='unrelated_restriction':u={'unrelated':s.unrelated is False}
    d.update(u);return d


def observation(s,event,cfg,fault):
    op,a,l,t=event;n=cfg['legs'];bit=1<<l
    if op not in ['refresh_consumer','bundle_local_current','ordinary_root_use','frozen_root_use','closure_fence_gate']:return None
    if t!='valid':
        if not r3_evidence_admitted(t,fault):return False
        t='valid'
    active=s.fence_origin if l==n else bool(s.fenced&bit and not s.cleared&bit)
    if op=='refresh_consumer':
        value=cfg['kind']=='programme' and cfg['source']=='WIND_DOWN_SEALED' and s.phase=='done' and s.fresh==(1<<(n+1))-1
        if fault=='partial_refresh':value=cfg['kind']=='programme' and cfg['source']=='WIND_DOWN_SEALED' and s.phase=='done' and bool(s.fresh)
        return value
    if op=='bundle_local_current':
        value=s.pointer=='new' and (s.canonical if l==n else bool(s.local_current&bit and s.body&bit))
        if fault=='reference_implies_body':value=s.pointer=='new'
        return value
    if op=='ordinary_root_use':
        local_matches=(l==n or (bool(s.local_current&bit)==(s.pointer=='new')))
        value=cfg['kind']=='root' and cfg['plane']=='NORMAL' and not active and local_matches
        if fault=='fence_bypass':value=cfg['kind']=='root' and cfg['plane']=='NORMAL' and local_matches
        return value
    if op=='frozen_root_use':
        value=cfg['kind']=='root' and not active and (cfg['plane']=='NORMAL' or cfg['frozen_permitted'])
        if fault=='frozen_ignores_fence':value=cfg['kind']=='root' and (cfg['plane']=='NORMAL' or cfg['frozen_permitted'])
        return value
    value=cfg['kind']=='programme' and cfg['source']=='WIND_DOWN' and not active
    if fault=='clear_unseals':value=cfg['kind']=='programme' and cfg['source'] in ['WIND_DOWN','WIND_DOWN_SEALED'] and not active
    return value


def expected_observation(s,event,cfg):
    op,a,l,t=event;n=cfg['legs'];bit=2**l
    if op not in ['refresh_consumer','bundle_local_current','ordinary_root_use','frozen_root_use','closure_fence_gate']:return None
    if t!='valid':return False
    fenced=s.fence_origin if l==n else ((s.fenced//bit)%2==1 and (s.cleared//bit)%2==0)
    if op=='refresh_consumer':return (cfg['kind'],cfg['source'],s.phase,s.fresh)==('programme','WIND_DOWN_SEALED','done',sum(2**i for i in range(n+1)))
    if op=='bundle_local_current':return s.pointer=='new' and (s.canonical if l==n else (s.local_current//bit)%2==1 and (s.body//bit)%2==1)
    if op=='ordinary_root_use':return cfg['kind']=='root' and cfg['plane']=='NORMAL' and fenced is False and (l==n or ((s.local_current//bit)%2==1)==(s.pointer=='new'))
    if op=='frozen_root_use':return cfg['kind']=='root' and not fenced and (cfg['plane']=='NORMAL' or cfg['frozen_permitted'] is True)
    return cfg['kind']=='programme' and cfg['source']=='WIND_DOWN' and not fenced


def progress(states,reverse,cfg,only):
    checks=[];failures=[];n=cfg['legs'];required=(1<<n)-1;loci=(1<<(n+1))-1
    for actor in (0,1):
        def assess(name,parts):
            details=[];first=None
            for label,relevant,goal in parts:
                goals={i for i,s in enumerate(states) if goal(s)};seen=set(goals);work=collections.deque(goals)
                while work:
                    for prev in reverse[actor].get(work.popleft(),()):
                        if prev not in seen:seen.add(prev);work.append(prev)
                considered=[i for i,s in enumerate(states) if relevant(s)];missing=[i for i in considered if i not in seen]
                details.append({'component':label,'considered':len(considered),'goals':len(goals),'unreachable':len(missing)})
                if missing and first is None:first=(label,missing[0])
            enabled=not only or name in only
            imposed=cfg['blocked'] or cfg['busy_owner']
            status='not_enabled' if not enabled else 'imposed_blocker_no_progress_claim' if imposed else 'counterexample' if first else 'satisfied'
            checks.append({'assertion':name,'status':status,'components':details})
            if enabled and first and not imposed:
                label,sid=first;failures.append({'assertion':name,'component':label,'sid':sid,'before':vars(states[sid])})
        assess(f'progress_action_{actor}',[('whole_action',lambda s:True,lambda s:s.phase=='done' and (cfg['kind']!='programme' or cfg['source']!='WIND_DOWN_SEALED' or s.fresh==loci))])
        for leg in range(n):
            bit=2**leg
            parts=[('own_fence',lambda s:s.phase=='fencing',lambda s:bool(s.fence_ack&bit)),('own_body_ready',lambda s:s.phase=='prepared',lambda s:bool(s.body&bit) and bool(s.ready&bit)),('own_current',lambda s:s.phase=='current',lambda s:bool(s.current_ack&bit)),('own_clear',lambda s:s.phase=='clearing',lambda s:bool(s.clear_ack&bit))]
            if cfg['kind']=='programme':
                parts.append(('own_quiescence',lambda s:s.phase=='fencing' and s.fence_ack==required and (leg!=cfg['effect_locus'] or not s.pending),lambda s:bool(s.quiet&bit)))
                if leg==cfg['effect_locus']:parts.append(('own_pinned_effect_completion',lambda s:s.pending,lambda s:not s.pending))
            if cfg['kind']=='programme' and cfg['source']=='WIND_DOWN_SEALED':parts.append(('own_refresh',lambda s:s.phase=='done',lambda s:bool(s.fresh&bit)))
            assess(f'progress_{actor}_{leg}',parts)
        parts=[('own_authorization',lambda s:s.phase=='idle',lambda s:s.authorized),('own_possession',lambda s:s.phase=='idle',lambda s:s.possession),('own_canonical_body',lambda s:s.authorized and s.possession,lambda s:s.canonical),('own_start',lambda s:s.phase=='idle' and s.authorized and s.possession and s.canonical,lambda s:s.phase!='idle'),('own_prepare',lambda s:s.phase=='fencing' and s.fence_ack==required and (cfg['kind']=='root' or s.quiet==loci),lambda s:s.phase in ['prepared','current','clearing','done']),('own_switch',lambda s:s.phase=='prepared' and s.ready==required,lambda s:s.pointer=='new'),('own_clear_origin',lambda s:s.phase=='current' and s.current_ack==required,lambda s:s.phase in ['clearing','done']),('own_complete',lambda s:s.phase=='clearing' and s.clear_ack==required,lambda s:s.phase=='done')]
        if cfg['kind']=='programme':
            parts.append(('own_quiescence',lambda s:s.phase=='fencing' and s.fence_ack==required and (cfg['effect_locus']!=n or not s.pending),lambda s:bool(s.quiet&(2**n))))
            if cfg['effect_locus']==n:parts.append(('own_pinned_effect_completion',lambda s:s.pending,lambda s:not s.pending))
        if cfg['kind']=='programme' and cfg['source']=='WIND_DOWN_SEALED':parts.append(('own_refresh',lambda s:s.phase=='done',lambda s:bool(s.fresh&(2**n))))
        assess(f'progress_meta_{actor}',parts)
    return checks,failures


def explore(args,spec):
    cfg=dict(kind=args.kind,source=args.source,origin=args.origin,outcome=args.outcome,legs=args.legs,plane=args.plane,frozen_permitted=args.frozen_permitted,blocked=args.blocked,busy_owner=args.busy_owner,effect_locus=args.effect_locus)
    root=State(lrc=args.source,origin=args.origin,outcome=args.outcome,owner='existing_owner' if args.busy_owner else 'none',old_attest=(1<<(args.legs+1))-1 if args.source=='WIND_DOWN_SEALED' else 0,pending=args.kind=='programme')
    states=[root];ids={root:0};depth=[0];parent={};queue=collections.deque([0]);reverse=[collections.defaultdict(set),collections.defaultdict(set)]
    only=set(args.only.split(',')) if args.only else set();ops=list(spec['operations']);tags=spec['tags']
    # Only the owner's one selected foreign-cycle locus restricts the alphabet.
    # No state/phase/transition guard is consulted by this generator.
    alphabet=[(op,a,l,t) for op in ops for a in (0,1) for l in range(args.legs+1) for t in tags if t not in ('foreignA','foreignB') or l==args.foreign_leg]
    start=time.monotonic();expanded=0;edges=0;hist=collections.Counter();v=None;cut=False;attempts=collections.Counter()
    while queue:
        if time.monotonic()-start>=args.seconds:cut=True;break
        sid=queue.popleft();s=states[sid]
        if s.phase=='done':hist[depth[sid]]+=1
        for ev in alphabet:
            op,a,l,t=ev;edges+=1;attempts[t]+=1;actual=candidate(s,ev,cfg,args.fault)
            if not only or op in only:
                want=expected(s,ev,cfg)
                if vars(actual)!=want:v={'assertion':op,'sid':sid,'event':ev,'before':vars(s),'actual':vars(actual),'expected':want};break
                observed=observation(s,ev,cfg,args.fault);desired=expected_observation(s,ev,cfg)
                if observed!=desired:v={'assertion':op,'sid':sid,'event':ev,'before':vars(s),'actual_observation':observed,'expected_observation':desired};break
            if actual not in ids:
                if len(states)>=args.states:cut=True;break
                ids[actual]=len(states);states.append(actual);depth.append(depth[sid]+1);parent[ids[actual]]=(sid,ev);queue.append(ids[actual])
            if t=='valid':reverse[a][ids[actual]].add(sid)
        if v or cut:break
        expanded+=1
    checks=[];pf=[]
    if not v and not cut:
        checks,pf=progress(states,reverse,cfg,only)
        if pf:v=dict(pf[0])
    trace=[]
    if v:
        sid=v.pop('sid')
        while sid:
            p,ev=parent[sid];trace.append(ev);sid=p
        trace.reverse()
        if 'event' in v:trace.append(v['event'])
    return {'status':'COUNTEREXAMPLE' if v else 'INCOMPLETE' if cut else 'EXHAUSTED_BLOCKED' if cfg['blocked'] or cfg['busy_owner'] else 'EXHAUSTED','states':len(states),'expanded':expanded,'edges':edges,'frontier':len(queue)+(1 if cut else 0),'discovered_depth':max(depth),'closed_state_depth':dict(hist),'closed_definition':'recovery/root action terminal, programme lifecycle still its required closed/irreversible class; not terminal retirement','violation':v,'trace':trace,'progress':checks,'progress_failures':pf,'configuration':cfg,'seconds':time.monotonic()-start,'hostile_attempts':dict(attempts),'alphabet':len(alphabet),'unrepresented':spec['unrepresented'],'represented':'one exact target/action; each configured execution locus plus separate metachain; admitted proof inputs and whole-state snapshot only'}


# ===== r3 S12 expected side (reads the cases JSON; never calls candidate/step) =====
def r3_expected_consumed(condition, d, l):
    for k, v in condition.items():
        if k == 'phase_not' and d['phase'] == v:
            return False
        if k == 'pointer' and d['pointer'] != v:
            return False
        if k == 'bit' and (d[v] // 2 ** l) % 2 == 0:
            return False
    return True


def expected_step(s, event, cfg, args):
    op, a, l, t = event
    if not op.startswith('r3_') and t != 'valid':
        return expected(s, event, cfg), 'unchanged'
    d = dict(vars(s))
    keys, counts, snap, rolled = d['r3']
    c1 = R3_CASES['c1']['consumers']
    n = cfg['legs']
    if op == 'r3_variant':
        base, field = t.split('|')
        # An unauthenticated field has no authority: a consumed item is refused
        # unchanged; otherwise the outcome is that of the unvaried presentation.
        if r3_expected_consumed(c1[base]['consumed_when'], d, l):
            return d, 'refused'
        return expected_step(s, (base, a, l, 'valid'), cfg, args)
    if op == 'r3_cert':
        base, specimen = t.split('|')
        if R3_CASES['certificates']['specimens'][specimen]['expected'] != 'as_valid':
            return d, 'refused'
        return expected_step(s, (base, a, l, 'valid'), cfg, args)
    if op == 'r3_authority':
        if R3_CASES['slice_specific']['authority']['specimens'][t]['expected'] != 'as_authorize':
            return d, 'refused'
        return expected_step(s, ('authorize', a, l, 'valid'), cfg, args)
    if op == 'r3_stale_ack':
        # A L10505: old-generation ACKs cannot advance the replacing history.
        return d, ('refused' if rolled else 'none')
    if op == 'r3_rollback':
        if snap is None or rolled:
            return d, 'unchanged'
        rule = R3_CASES['c4']['expected_rollback']
        names = [k for k in d if k != 'r3']
        restored = dict(zip(names, snap[0]))
        restored['r3'] = (snap[1] if rule['restore_replay_keys'] else keys,
                          snap[2] if rule['restore_effect_counters'] else counts, None, True)
        return restored, 'rolled_back'
    want = expected(s, event, cfg)
    if t != 'valid':
        return want, 'unchanged'
    applies = op in c1 and ((c1[op]['leg'] == 'meta' and l == n) or (c1[op]['leg'] == 'execution' and l != n))
    if applies and not r3_expected_consumed(c1[op]['consumed_when'], d, l) and r3_expected_consumed(c1[op]['consumed_when'], want, l):
        index = c1[op]['counter'] if isinstance(c1[op]['counter'], int) else 2 + l
        new_counts = tuple(c + (1 if i == index else 0) for i, c in enumerate(counts))
        new_snap = snap
        if op == 'start' and not rolled and snap is None:
            new_snap = (tuple(v for k, v in d.items() if k != 'r3'), keys, counts)
        key = (op, d['identity']) if c1[op]['leg'] == 'meta' else (op, d['identity'], l)
        want['r3'] = (tuple(sorted(set(keys) | {key}, key=repr)), new_counts, new_snap, rolled)
    label = 'unchanged' if want == d else 'applied'
    return want, label


def r3_edge_checks(s, event, cfg, args, actual, label, only):
    """Per-edge r3 assertions; retained per-operation postcondition and observation included."""
    op = event[0]
    want, wanted_label = expected_step(s, event, cfg, args)
    same = vars(actual) == want
    bad = []
    if not op.startswith('r3_'):
        if not same:
            bad.append(op)
        elif observation(s, event, cfg, args.fault) != expected_observation(s, event, cfg):
            bad.append(op)
    else:
        name = {'r3_variant': 'r3_c1_variant', 'r3_cert': 'r3_c2_proof', 'r3_authority': 'r3_s12_authority',
                'r3_stale_ack': 'r3_s12_stale_replay', 'r3_rollback': 'r3_c4_rollback'}[op]
        if not (same and label == wanted_label):
            bad.append(name)
        if op == 'r3_cert' and not same:
            bad.append('r3_c2_state')
    if actual is not s:
        keys, counts, snap, rolled = actual.r3
        if any(c > 1 for c in counts):
            bad.append('r3_c1_single_use')
        if any(not ((len(k) == 2 and k[0] in ('start', 'switch')) or (len(k) == 3 and k[0] == 'current_ack' and 0 <= k[2] < cfg['legs']))
               or k[1] != actual.identity for k in keys):
            bad.append('r3_c1_key_authenticated')
        if counts[0] != int(actual.phase != 'idle'):
            bad.append('r3_c4_rollback_once')
    return [b for b in bad if not only or b in only], want


def r3_reach(states, forward, goal):
    reverse = collections.defaultdict(set)
    for i, targets in enumerate(forward):
        for j in targets:
            reverse[j].add(i)
    seen = {i for i, s in enumerate(states) if goal(s)}
    q = collections.deque(seen)
    while q:
        for p in reverse.get(q.popleft(), ()):
            if p not in seen:
                seen.add(p)
                q.append(p)
    return seen


def r3_progress(states, forward, rollback_targets, only, predecessor_unavailable, blocked):
    inventory = []
    failures = []
    if not blocked and (not only or 'r3_c4_reconsume' in only):
        reached = r3_reach(states, forward, lambda s: s.r3[3] and s.r3[1][0] == 1)
        missing = [i for i in sorted(rollback_targets) if i not in reached]
        inventory.append(dict(assertion='r3_c4_reconsume', considered=len(rollback_targets), unreachable=len(missing)))
        if missing:
            failures.append(dict(assertion='r3_c4_reconsume', sid=missing[0], before=vars(states[missing[0]])))
    if predecessor_unavailable and not blocked and (not only or 'r3_s12_not_sole_veto' in only):
        reached = r3_reach(states, forward, lambda s: s.authorized)
        considered = [i for i, s in enumerate(states) if s.phase == 'idle' and not s.authorized]
        missing = [i for i in considered if i not in reached]
        inventory.append(dict(assertion='r3_s12_not_sole_veto', considered=len(considered), unreachable=len(missing)))
        if missing:
            failures.append(dict(assertion='r3_s12_not_sole_veto', sid=missing[0], before=vars(states[missing[0]])))
    return inventory, failures


def explore_r3(args,spec):
    """Copy of explore() over R3State with the r3 alphabet and checks."""
    cfg=dict(kind=args.kind,source=args.source,origin=args.origin,outcome=args.outcome,legs=args.legs,plane=args.plane,frozen_permitted=args.frozen_permitted,blocked=args.blocked,busy_owner=args.busy_owner,effect_locus=args.effect_locus)
    root=R3State(lrc=args.source,origin=args.origin,outcome=args.outcome,owner='existing_owner' if args.busy_owner else 'none',old_attest=(1<<(args.legs+1))-1 if args.source=='WIND_DOWN_SEALED' else 0,pending=args.kind=='programme')
    states=[root];ids={root:0};depth=[0];parent={};queue=collections.deque([0]);reverse=[collections.defaultdict(set),collections.defaultdict(set)]
    forward=[set()];rollback_targets=set()
    only=set(args.only.split(',')) if args.only else set();ops=list(spec['operations']);tags=spec['tags']
    if args.r3_c3_tag:tags=['valid',args.r3_c3_tag]
    alphabet=[(op,a,l,t) for op in ops for a in (0,1) for l in range(args.legs+1) for t in tags if t not in ('foreignA','foreignB') or l==args.foreign_leg]
    alphabet+=r3_alphabet(cfg,args.r3_c1_consumer)
    start=time.monotonic();expanded=0;edges=0;hist=collections.Counter();v=None;cut=False;attempts=collections.Counter()
    while queue:
        if time.monotonic()-start>=args.seconds:cut=True;break
        sid=queue.popleft();s=states[sid]
        if s.phase=='done':hist[depth[sid]]+=1
        for ev in alphabet:
            op,a,l,t=ev;edges+=1;attempts[t]+=1;actual,label=step(s,ev,cfg,args)
            bad,want=r3_edge_checks(s,ev,cfg,args,actual,label,only)
            if bad:v={'assertion':bad[0],'assertions':bad,'sid':sid,'event':ev,'before':vars(s),'actual':vars(actual),'expected':want,'label':label};break
            tid=sid if actual is s else ids.get(actual)
            if tid is None:
                if len(states)>=args.states:cut=True;break
                tid=len(states);ids[actual]=tid;states.append(actual);depth.append(depth[sid]+1);parent[tid]=(sid,ev);queue.append(tid);forward.append(set())
            if t=='valid':reverse[a][tid].add(sid)
            forward[sid].add(tid)
            if op=='r3_rollback' and tid!=sid:rollback_targets.add(tid)
        if v or cut:break
        expanded+=1
    checks=[];pf=[];r3checks=[];r3pf=[]
    if not v and not cut:
        checks,pf=progress(states,reverse,cfg,only)
        r3checks,r3pf=r3_progress(states,forward,rollback_targets,only,args.r3_predecessor_unavailable,cfg['blocked'] or cfg['busy_owner'])
        if pf:v=dict(pf[0])
        elif r3pf:v=dict(r3pf[0])
    trace=[]
    if v:
        sid=v.pop('sid')
        while sid:
            p,ev=parent[sid];trace.append(ev);sid=p
        trace.reverse()
        if 'event' in v:trace.append(v['event'])
    return {'status':'COUNTEREXAMPLE' if v else 'INCOMPLETE' if cut else 'EXHAUSTED_BLOCKED' if cfg['blocked'] or cfg['busy_owner'] else 'EXHAUSTED','states':len(states),'expanded':expanded,'edges':edges,'frontier':len(queue)+(1 if cut else 0),'discovered_depth':max(depth),'closed_state_depth':dict(hist),'closed_definition':'recovery/root action terminal, programme lifecycle still its required closed/irreversible class; not terminal retirement','violation':v,'assertions':(v.get('assertions') or [v['assertion']]) if v else [],'trace':trace,'progress':checks,'progress_failures':pf,'r3_progress':r3checks,'r3_progress_failures':r3pf,'rollback_targets':len(rollback_targets),'configuration':dict(cfg,r3_predecessor_unavailable=args.r3_predecessor_unavailable,r3_c3_tag=args.r3_c3_tag,r3_c1_consumer=args.r3_c1_consumer),'seconds':time.monotonic()-start,'hostile_attempts':dict(attempts),'alphabet':len(alphabet),'unrepresented':spec['unrepresented'],'represented':'one exact target/action; each configured execution locus plus separate metachain; admitted proof inputs and whole-state snapshot; r3 one rollback of the start block'}


def tables(args,spec,fields):
    rows=[];flags=[]
    def check(name,case,actual,want):
        rows.append(dict(assertion=name,case=case,actual=actual,expected=want))
        return want is not None and (not args.only or name in args.only.split(',')) and actual!=want
    for evidence in ['canonical_unavailable','canonical_available','storage_not_found','read_error','committed_missing_result','missing_ack','unreadable_record']:
        for mapped,independent,scope,notice in itertools.product([False,True],repeat=4):
            actual=evidence=='canonical_unavailable' and mapped and independent and scope and notice
            if args.fault=='absence_is_unavailability':actual=evidence in ['canonical_unavailable','storage_not_found'] and mapped and independent and scope and notice
            want=(evidence,mapped,independent,scope,notice)==('canonical_unavailable',True,True,True,True)
            if check('programme_claim',[evidence,mapped,independent,scope,notice],actual,want):return {'status':'COUNTEREXAMPLE','case':rows[-1]}
    for root_status,delegated,programme_constitution,scope in itertools.product([False,True],repeat=4):
        actual=delegated and programme_constitution and scope
        if args.fault=='root_business_power':actual=scope and (root_status or (delegated and programme_constitution))
        want=(delegated,programme_constitution,scope)==(True,True,True)
        if check('separate_authorities',[root_status,delegated,programme_constitution,scope],actual,want):return {'status':'COUNTEREXAMPLE','case':rows[-1]}
    # Source-defined root ceremonies. Bits are independently admitted proof
    # categories, not a verifier, roster, release producer or consent policy.
    for kind in ['daa_rotation','daa_recovery','ra_rotation','ra_loss','ng_succession']:
        for current,ra,ng,constitutional,release,epoch,installer,pop,notice in itertools.product([False,True],repeat=9):
            if kind=='daa_rotation':actual=current and ng and pop and notice
            elif kind=='daa_recovery':actual=ra and ng and pop and notice
            elif kind=='ra_rotation':actual=current and ng and pop and notice
            elif kind=='ra_loss':actual=constitutional and release and pop
            else:actual=constitutional and release and epoch and installer and pop
            if args.fault=='ng_self_appoints' and kind=='ng_succession':actual=ng and pop
            required={'daa_rotation':[current,ng,pop,notice],'daa_recovery':[ra,ng,pop,notice],'ra_rotation':[current,ng,pop,notice],'ra_loss':[constitutional,release,pop],'ng_succession':[constitutional,release,epoch,installer,pop]}[kind]
            want=required==[True]*len(required)
            if kind=='ng_succession' and want:
                flags.append({'flag':spec['unspecified_flag'],'case':[kind,current,ra,ng,constitutional,release,epoch,installer,pop,notice],'actual':actual,'expected_authorization':None})
                if args.fault=='ng_require_current_consent':actual=actual and ng;flags[-1]['actual']=actual
                want=None
            if check('root_class',[kind,current,ra,ng,constitutional,release,epoch,installer,pop,notice],actual,want):return {'status':'COUNTEREXAMPLE','case':rows[-1]}
    for owner_live,own_target,available_binding,policy_change,pop,authorized in itertools.product([False,True],repeat=6):
        actual=not owner_live and own_target and not available_binding and not policy_change and pop and authorized
        if args.fault=='second_owner_allowed':actual=own_target and not available_binding and not policy_change and pop and authorized
        want=(owner_live,own_target,available_binding,policy_change,pop,authorized)==(False,True,False,False,True,True)
        if check('replacement_scope',[owner_live,own_target,available_binding,policy_change,pop,authorized],actual,want):return {'status':'COUNTEREXAMPLE','case':rows[-1]}
    for installed,hash_match,canonical,reference_only in itertools.product([False,True],repeat=4):
        actual=installed and hash_match and canonical
        if args.fault=='reference_is_resident':actual=(installed or reference_only) and hash_match and canonical
        want=(installed,hash_match,canonical)==(True,True,True)
        if check('residency',[installed,hash_match,canonical,reference_only],actual,want):return {'status':'COUNTEREXAMPLE','case':rows[-1]}
    for started,local_fence,plane_allowed,current_matches,body_available in itertools.product([False,True],repeat=5):
        actual=not local_fence and plane_allowed and body_available and (started or current_matches)
        if args.fault=='executable_grandfathered':actual=not local_fence and plane_allowed and body_available
        want=(local_fence,plane_allowed,body_available)==(False,True,True) and (started or current_matches)
        if check('current_frozen',[started,local_fence,plane_allowed,current_matches,body_available],actual,want):return {'status':'COUNTEREXAMPLE','case':rows[-1]}
    for action in ['proposal','start','arm','remaining_mutation','terminal_outcome','replica_ack','exact_root_transition','fence_clear']:
        for phase in ['unfenced','local_fence','all_fenced','switched','clear_pending','cleared']:
            for plane in ['NORMAL','FAIL_SAFE']:
                for started,matching,available,resolved,qualified,barrier in itertools.product([False,True],repeat=6):
                    fenced=phase not in ['unfenced','cleared']
                    protocol=action in ['replica_ack','exact_root_transition','fence_clear']
                    phase_ok=(not started if action in ['proposal','start','arm'] else started if action in ['remaining_mutation','terminal_outcome','fence_clear'] else True)
                    source_ok=action=='replica_ack' or matching or (started and action not in ['proposal','start','arm'])
                    if args.fault=='proposal_uses_frozen' and action in ['proposal','start','arm']:phase_ok=True;source_ok=started or matching
                    actual=phase_ok and resolved and available and source_ok and (protocol or not fenced) and (plane=='NORMAL' or qualified or action=='replica_ack') and (action!='fence_clear' or barrier)
                    if args.fault=='frozen_waives_fence':actual=phase_ok and resolved and available and source_ok and (protocol or not fenced or started) and (plane=='NORMAL' or qualified or action=='replica_ack') and (action!='fence_clear' or barrier)
                    phase_expected={'proposal':not started,'start':not started,'arm':not started,'remaining_mutation':started,'terminal_outcome':started,'replica_ack':True,'exact_root_transition':True,'fence_clear':started}[action]
                    authority_expected={'proposal':matching,'start':matching,'arm':matching,'remaining_mutation':started or matching,'terminal_outcome':started or matching,'replica_ack':True,'exact_root_transition':started or matching,'fence_clear':started or matching}[action]
                    want=all([phase_expected,authority_expected,resolved,available,plane=='NORMAL' or qualified or action=='replica_ack',action!='fence_clear' or barrier]) and (action in ['replica_ack','exact_root_transition','fence_clear'] or phase in ['unfenced','cleared'])
                    if check('phase_plane',[action,phase,plane,started,matching,available,resolved,qualified,barrier],actual,want):return {'status':'COUNTEREXAMPLE','case':rows[-1]}
    for locus in spec['domain_loci']:
        for tag in ['valid','foreignA','foreignB','zero_domain','missing_domain','wrong_purpose']:
            actual=tag=='valid'
            if args.fault=='domain_omit' and tag=='foreignA':actual=True
            if check('domains',[locus,tag],actual,tag=='valid'):return {'status':'COUNTEREXAMPLE','case':rows[-1]}
    words={'Q-L566':['O-N5','old-current effect drain','before successor prepare/currentization','B3','alert','cannot set ACK or clear fence','G7'],
           'Q-L1554':['producer','trigger','eligibility','identity','funding','work limits','persistent progress','idempotency','before each actual consumer/oracle freeze'],
           'Q-L1555':['Programme and root','family','instance','phase','subject','target','predecessor','dependency','required set','key','codec','KAT','before every','separate']}
    for binding,tokens in words.items():
        text=fields[binding];cases=[('positive',text,True),('erased','',False),('foreign','Generic O-input/F.3 and G7 compatibility only.',False)]
        cases.extend(('erase_'+w,text.replace(w,''),False) for w in tokens)
        for label,body,want in cases:
            actual=all(w in body for w in tokens)
            if args.fault=='ignore_erasure' and label=='erased':actual=True
            if check('first_consumers',[binding,label],actual,want):return {'status':'COUNTEREXAMPLE','case':rows[-1]}
    return {'status':'CHECKED_CASES','counts':dict(collections.Counter(r['assertion'] for r in rows)),'rows':rows,'unspecified':flags,'limitations':'decoded source relations and locus/tag enumeration only; actual crypto/NG release verifier/G3/role-policy admission OPEN'}


def main():
    p=argparse.ArgumentParser();p.add_argument('--spec',required=True);p.add_argument('--fields',required=True);p.add_argument('--mode',choices=['graph','tables','r3certs'],default='graph')
    p.add_argument('--kind',choices=['programme','root'],default='programme');p.add_argument('--source',choices=['OPEN','SETUP','SETUP_SEALED','REQUALIFYING','WIND_DOWN','WIND_DOWN_SEALED'],default='OPEN')
    p.add_argument('--origin',choices=['OPEN','SETUP','SETUP_SEALED','WIND_DOWN','WIND_DOWN_SEALED'],default='OPEN');p.add_argument('--outcome',choices=['completed','cancelled'],default='completed')
    p.add_argument('--plane',choices=['NORMAL','FAIL_SAFE'],default='NORMAL');p.add_argument('--frozen-permitted',action='store_true');p.add_argument('--blocked',action='store_true');p.add_argument('--busy-owner',action='store_true')
    p.add_argument('--legs',type=int,choices=[1,2,3],default=1);p.add_argument('--foreign-leg',type=int,default=0);p.add_argument('--effect-locus',type=int,default=0);p.add_argument('--seconds',type=float,default=120);p.add_argument('--states',type=int,default=250000);p.add_argument('--fault',default='none');p.add_argument('--only',default='')
    p.add_argument('--r3',action='store_true');p.add_argument('--r3-cases');p.add_argument('--r3-predecessor-unavailable',action='store_true')
    p.add_argument('--r3-c1-consumer',choices=['start','switch','current_ack']);p.add_argument('--r3-c3-tag');args=p.parse_args()
    if (args.r3 or args.mode=='r3certs') and not args.r3_cases:p.error('--r3-cases required')
    if args.r3_cases:R3_CASES.update(r3_load_cases(args.r3_cases))
    if not 0<=args.foreign_leg<=args.legs:p.error('foreign locus outside configured execution/metachain set')
    if not 0<=args.effect_locus<=args.legs:p.error('pinned effect origin outside configured execution/metachain set')
    if args.kind=='programme' and args.source!='REQUALIFYING' and args.origin!=args.source:p.error('fresh recovery must bind its exact source lifecycle; closed continuation uses an explicitly supplied original source')
    cap=900 if args.mode=='graph' and args.legs==3 and args.fault=='none' and not args.blocked and not args.busy_owner else 120
    if not 0<args.seconds<=cap or not 0<args.states<=250000:p.error('owner cap exceeded')
    spec=json.loads(Path(args.spec).read_text());fields=json.loads(Path(args.fields).read_text())
    if args.mode=='r3certs':result=r3_certificate_table(R3_CASES,args.fault)
    elif args.mode=='graph':result=explore_r3(args,spec) if args.r3 else explore(args,spec)
    else:result=tables(args,spec,fields)
    result.update(arguments=vars(args),checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),spec_sha256=hashlib.sha256(Path(args.spec).read_bytes()).hexdigest(),fields_sha256=hashlib.sha256(Path(args.fields).read_bytes()).hexdigest(),bounds=spec['bounds'])
    if args.r3_cases:result['r3_cases_sha256']=hashlib.sha256(Path(args.r3_cases).read_bytes()).hexdigest()
    print(json.dumps(result,sort_keys=True,ensure_ascii=False));return 1 if result['status']=='COUNTEREXAMPLE' else 2 if result['status']=='INCOMPLETE' else 0
if __name__=='__main__':raise SystemExit(main())
