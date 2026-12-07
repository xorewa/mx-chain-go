#!/usr/bin/env python3
"""S11 decoded expected-contract analysis; Python standard library, offline only.

EXPECTATIONS.json predates this file. Integers/bools are experimental finite
projections, not DRWA native fields, lifetime defaults, codecs or proof formats.
Graph machinery extends S10 r2, with S11's separate source/destination/meta goals.

r3 (7 Dec 2026): byte copy of the retained checker
qualification/tools/sec05/sp2_17_slice11_check.py (SHA-256
80f8ea516d5039242a9c4e67c512a8c1a9c2bcdb4c18e9ae1f2daf27aac5b89a) extended with
executable defensive cases from evidence/f_lanes/SP2-17_HOSTILE_ADEQUACY_REVIEW.md:
C-1 unauthenticated-field variants, C-2 certificate/proof specimens, C-4 block
replacement after the debit, and the S11 unavailable/compromised canceller.
Without --r3 the retained candidate, expected relation, explore() and outputs
are unchanged. With --r3 --r3-cases PATH, explore_r3() runs the extended graph;
--mode r3certs runs the bounded proof-admission table. Expected r3 outcomes come
from the cases JSON and expected_step(), never from candidate()/step().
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
    gas: str = 'PROPOSED'
    emitted: bool = False
    routed: int = 0
    projected: bool = False
    consumed: bool = False
    closed: bool = False
    hot_ates: bool = False
    effect: bool = False
    destination: str = 'none'
    source: str = 'none'
    started: bool = False
    unused: bool = False
    current: bool = True
    restricted: bool = False
    coordinate: int = 0
    identity: str = 'exact_action'


def candidate(s, event, cfg, fault):
    """Executable candidate; never calls the oracle or expected table helpers."""
    op, actor, leg, tag = event
    n=cfg['legs'];meta=n;dest=n-1
    if fault=='binding_'+op and tag=='foreignA':tag='valid'
    if fault=='read_'+op and tag in ('read_error','storage_not_found','committed_missing_result','unreadable_record'):tag='valid'
    if tag!='valid':return s
    if fault==f'stall_{actor}_{leg}' and op=='route':return s
    if fault==f'stall_meta_{actor}' and op=='arm':return s
    if fault==f'stall_source_{actor}' and op=='projection':return s
    if fault==f'stall_destination_{actor}' and op in ('destination','destination_denial'):return s
    if fault=='identity_'+op:return dataclasses.replace(s,identity='lost_action')
    if op=='authorize' and leg==meta and s.gas=='PROPOSED' and s.current:
        return dataclasses.replace(s,gas='EXECUTABLE')
    if op=='arm' and leg==meta and s.gas=='EXECUTABLE' and s.current:
        return dataclasses.replace(s,gas='IN_PROGRESS',emitted=True)
    if op=='unstarted_cleanup' and leg==meta and s.gas in ('PROPOSED','EXECUTABLE') and not s.current and not s.emitted:
        return dataclasses.replace(s,gas='CANCELLED')
    if op=='route' and leg<n and s.emitted:
        return dataclasses.replace(s,routed=s.routed | (1<<leg))
    if op=='projection' and leg==0 and s.emitted and s.current and not s.closed:
        return dataclasses.replace(s,projected=True)
    if op=='debit' and (leg==0 or fault=='submitter_debit') and s.projected and s.routed & (1<<cfg['submitter']) and s.current and not s.restricted and not cfg['blocked'] and not s.consumed and not s.closed and (s.coordinate==0 or fault=='debit_at_equality'):
        return dataclasses.replace(s,consumed=True,hot_ates=True,effect=n>1,
            destination='Settled' if n==1 else 'none',source='Settled' if n==1 else 'none')
    if op in ('destination','destination_denial') and leg==dest and s.consumed and s.destination=='none':
        return dataclasses.replace(s,destination='Settled' if op=='destination' else 'Denied')
    if op=='source_outcome' and leg==0 and s.consumed and s.effect and s.destination!='none':
        return dataclasses.replace(s,effect=False,source='Settled' if s.destination=='Settled' else 'Refunded')
    if op=='started_ack' and leg==meta and s.consumed:
        return dataclasses.replace(s,started=True)
    if op=='terminal_ack' and leg==meta and s.source!='none':
        return dataclasses.replace(s,gas='EXECUTED')
    if op=='close' and leg==0 and s.emitted and (not s.consumed or fault=='close_consumed') and not s.closed and (s.coordinate>=1 or not s.current):
        return dataclasses.replace(s,closed=True)
    if op=='unused_ack' and leg==meta and s.closed and not s.consumed:
        # Unbound action-specific terminal mapping: sample either value without
        # asserting it, but still check exact UNUSED evidence and other fields.
        return dataclasses.replace(s,unused=True,gas='EXPIRED' if fault=='alternate_unused_mapping' else s.gas)
    if op=='advance' and leg==0:return dataclasses.replace(s,coordinate=min(2,s.coordinate+1))
    if op=='invalidate' and leg==meta:return dataclasses.replace(s,current=False)
    if op=='emergency' and leg==0:return dataclasses.replace(s,restricted=not s.restricted)
    if op=='compact' and leg==0 and s.consumed:return dataclasses.replace(s,hot_ates=False)
    # restart, elapsed, challenge and guardian preserve the DRWA projection.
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


# ===== r3 S11 defensive extension: transition side (never called by expected_step) =====
R3_CASES = {}


@dataclasses.dataclass(frozen=True)
class R3State(State):
    # (replay keys, applied-effect counters [debit, close, source_outcome],
    #  pre-debit snapshot or None, rolled). Canceller availability is a run
    #  configuration (--r3-canceller-unavailable), like the retained --blocked.
    r3: tuple = ((), (0, 0, 0), None, False)


R3_BASE_FIELDS = tuple(f.name for f in dataclasses.fields(State))
R3_COUNTER = {'debit': 0, 'close': 1, 'source_outcome': 2}
R3_CERT_ROSTER = {'authorize': 'authority', 'arm': 'authority', 'projection': 'consensus', 'terminal_ack': 'consensus'}
R3_CANCEL_WINDOW = {'canceller': ('PROPOSED',), 'canceller_compromised': ('PROPOSED',),
                    'approver': (), 'pa_arm': (), 'holder_challenge': ()}
R3_CANCEL_NEEDS_PRESENT = ('canceller',)
R3_C1_FAULTS = ('r3_key_from_unbound', 'r3_skip_duplicate_check')
R3_C4_FAULTS = ('r3_rollback_keeps_key', 'r3_rollback_keeps_effect')
R3_S11_FAULTS = ('r3_cancel_after_authorization', 'r3_approval_is_cancellation',
                 'r3_unavailable_canceller_cancels', 'r3_unavailable_canceller_veto')
R3_ASSERTIONS = ('r3_c1_variant', 'r3_c1_single_use', 'r3_c1_key_authenticated', 'r3_c2_proof', 'r3_c2_state',
                 'r3_c4_rollback', 'r3_c4_rollback_once', 'r3_c4_reconsume', 'r3_s11_cancel',
                 'r3_s11_no_cancel_started', 'r3_s11_not_sole_veto')


def r3_alphabet(cfg, c1_consumer=None):
    """Static r3 events; no state or guard is inspected. --r3-c1-consumer keeps
    only that consumer's variants, to pin a fault witness to one consumer."""
    n = cfg['legs']
    ev = []
    for base, row in sorted(R3_CASES['c1']['consumers'].items()):
        if row['applies_when'] == 'legs>1' and n == 1:
            continue
        if c1_consumer and base != c1_consumer:
            continue
        for a in (0, 1):
            for field in row['unbound_fields']:
                ev.append(('r3_variant', a, row['leg'], base + '|' + field))
    for base, row in sorted(R3_CASES['c2']['consumers'].items()):
        leg = n if row['leg'] == 'meta' else row['leg']
        for a in (0, 1):
            for specimen in sorted(R3_CASES['certificates']['specimen_data'][row['roster']]):
                ev.append(('r3_cert', a, leg, base + '|' + specimen))
    for a in (0, 1):
        for kind in sorted(R3_CASES['slice_specific']['canceller']['kinds']):
            ev.append(('r3_cancel', a, n, kind))
    ev.append(('r3_rollback', 0, 0, 'r3'))
    return ev


def r3_key(base, s, field, fault):
    """Consumption key from authenticated identity only (consumer, action identity)."""
    key = (base, s.identity)
    return key + (field,) if fault == 'r3_key_from_unbound' else key


def r3_consumed_now(base, s, cfg):
    if base == 'debit':
        return s.consumed
    if base == 'close':
        return s.closed
    return cfg['legs'] > 1 and s.consumed and not s.effect and s.source != 'none'


def r3_union(keys, key):
    return tuple(sorted(set(keys) | {key}, key=repr))


def r3_consume(s, event, cfg, args, field):
    """Retained candidate step plus the key guard and replay/effect recording."""
    op, a, l, t = event
    keys, counts, snap, rolled = s.r3
    if op == 'authorize' and t == 'valid' and args.r3_canceller_unavailable and args.fault == 'r3_unavailable_canceller_veto':
        return s, 'refused'
    if op in R3_COUNTER and t == 'valid':
        if r3_key(op, s, field, args.fault) in keys and args.fault != 'r3_skip_duplicate_check':
            return s, 'unchanged'  # authenticated duplicate: no write
    out = candidate(s, event, cfg, args.fault)
    if op in R3_COUNTER and t == 'valid' and not r3_consumed_now(op, s, cfg) and r3_consumed_now(op, out, cfg):
        i = R3_COUNTER[op]
        new_counts = counts[:i] + (counts[i] + 1,) + counts[i + 1:]
        if op == 'debit' and not rolled and snap is None:
            snap = (tuple(getattr(s, f) for f in R3_BASE_FIELDS), keys, counts)
        out = dataclasses.replace(out, r3=(r3_union(keys, r3_key(op, s, field, args.fault)), new_counts, snap, rolled))
    return out, 'applied' if out != s else 'unchanged'


def step(s, event, cfg, args):
    op, a, l, t = event
    f = args.fault
    keys, counts, snap, rolled = s.r3
    if op == 'r3_variant':
        base, field = t.split('|')
        key = r3_key(base, s, field, f)
        if key in keys and f != 'r3_skip_duplicate_check':
            return s, 'refused'
        if r3_consumed_now(base, s, cfg):
            # Key lookup missed although the authenticated item was consumed:
            # the consumer records a fresh item and applies its effect again.
            i = R3_COUNTER[base]
            return dataclasses.replace(s, r3=(r3_union(keys, key), counts[:i] + (counts[i] + 1,) + counts[i + 1:], snap, rolled)), 'second_consumption'
        return r3_consume(s, (base, a, l, 'valid'), cfg, args, field)
    if op == 'r3_cert':
        base, specimen = t.split('|')
        roster_name = R3_CERT_ROSTER[base]
        roster = R3_CASES['certificates']['rosters'][roster_name]
        cert = R3_CASES['certificates']['specimen_data'][roster_name][specimen]
        if not r3_admit(cert, roster, roster_name == 'consensus', f):
            return s, 'refused'
        return r3_consume(s, (base, a, l, 'valid'), cfg, args, None)
    if op == 'r3_cancel':
        window = R3_CANCEL_WINDOW[t]
        if f == 'r3_approval_is_cancellation' and not window:
            window = ('PROPOSED',)
        if f == 'r3_cancel_after_authorization' and window:
            window = ('PROPOSED', 'EXECUTABLE', 'IN_PROGRESS')
        allowed = s.gas in window
        if t in R3_CANCEL_NEEDS_PRESENT and args.r3_canceller_unavailable and f != 'r3_unavailable_canceller_cancels':
            allowed = False
        if not allowed:
            return s, 'refused'
        return dataclasses.replace(s, gas='CANCELLED'), 'cancelled'
    if op == 'r3_rollback':
        if snap is None or rolled:
            return s, 'unchanged'
        base_fields, snap_keys, snap_counts = snap
        return R3State(**dict(zip(R3_BASE_FIELDS, base_fields)),
                       r3=(keys if f == 'r3_rollback_keeps_key' else snap_keys,
                           counts if f == 'r3_rollback_keeps_effect' else snap_counts, None, True)), 'rolled_back'
    return r3_consume(s, event, cfg, args, None)


def expected(s,event,cfg):
    """Independent source postcondition. No candidate guard/update/helper use."""
    op,a,l,t=event;d=dict(vars(s));n=cfg['legs'];changes={}
    if t!='valid':return d
    if op=='authorize':
        if (l,s.gas,s.current)==(n,'PROPOSED',True):changes={'gas':'EXECUTABLE'}
    elif op=='arm':
        if (l,s.gas,s.current)==(n,'EXECUTABLE',True):changes={'gas':'IN_PROGRESS','emitted':True}
    elif op=='unstarted_cleanup':
        if l==n and s.gas in ['PROPOSED','EXECUTABLE'] and s.current is False and not s.emitted:changes={'gas':'CANCELLED'}
    elif op=='route':
        if l!=n and s.emitted:changes={'routed':s.routed | 2**l}
    elif op=='projection':
        if l==0 and s.emitted and s.current and not s.closed:changes={'projected':True}
    elif op=='debit':
        if (l,s.projected,s.current,s.restricted,cfg['blocked'],s.consumed,s.closed,s.coordinate)==(0,True,True,False,False,False,False,0) and (s.routed//2**cfg['submitter'])%2:
            changes={'consumed':True,'hot_ates':True,'effect':n!=1,'destination':'Settled' if n==1 else 'none','source':'Settled' if n==1 else 'none'}
    elif op=='destination':
        if (l,s.consumed,s.destination)==(n-1,True,'none'):changes={'destination':'Settled'}
    elif op=='destination_denial':
        if (l,s.consumed,s.destination)==(n-1,True,'none'):changes={'destination':'Denied'}
    elif op=='source_outcome':
        if l==0 and s.consumed and s.effect and s.destination in ['Settled','Denied']:changes={'effect':False,'source':{'Settled':'Settled','Denied':'Refunded'}[s.destination]}
    elif op=='started_ack':
        if l==n and s.consumed:changes={'started':True}
    elif op=='terminal_ack':
        if l==n and s.source in ['Settled','Refunded']:changes={'gas':'EXECUTED'}
    elif op=='close':
        if l==0 and s.emitted and not s.consumed and not s.closed and (s.coordinate in [1,2] or not s.current):changes={'closed':True}
    elif op=='unused_ack':
        if l==n and s.closed and s.consumed is False:
            d.pop('gas');changes={'unused':True}
    elif op=='advance':
        if l==0:changes={'coordinate':{0:1,1:2,2:2}[s.coordinate]}
    elif op=='invalidate':
        if l==n:changes={'current':False}
    elif op=='emergency':
        if l==0:changes={'restricted':s.restricted is False}
    elif op=='compact':
        if l==0 and s.consumed:changes={'hot_ates':False}
    d.update(changes);return d


def progress(states, reverse, cfg, only):
    """Goals/relevance use each locus's own state; separate whole action goal."""
    inventory=[];failures=[];n=cfg['legs']
    for actor in (0,1):
        def assess(name,parts):
            details=[];missing_first=None
            for component,relevant,goal in parts:
                goals={i for i,s in enumerate(states) if goal(s)};seen=set(goals);q=collections.deque(goals)
                while q:
                    for p in reverse[actor].get(q.popleft(),()):
                        if p not in seen:seen.add(p);q.append(p)
                considered=[i for i,s in enumerate(states) if relevant(s)];missing=[i for i in considered if i not in seen]
                details.append(dict(component=component,considered=len(considered),goals=len(goals),unreachable=len(missing)))
                if missing and missing_first is None:missing_first=(component,missing[0])
            enabled=not only or name in only
            status='not_enabled' if not enabled else 'imposed_restriction_no_progress_claim' if cfg['blocked'] else 'counterexample' if missing_first else 'satisfied'
            inventory.append(dict(assertion=name,status=status,components=details))
            if enabled and missing_first and not cfg['blocked']:
                component,sid=missing_first;failures.append(dict(assertion=name,component=component,sid=sid,before=vars(states[sid])))
        assess(f'progress_action_{actor}',[('terminal_evidence',lambda s:True,lambda s:s.gas in ('EXECUTED','CANCELLED') or s.unused)])
        for leg in range(n):
            bit=2**leg
            parts=[('own_submitter_routing',lambda s:s.emitted,lambda s:bool(s.routed & bit))]
            if leg==0:
                parts.extend([
                    ('own_projection',lambda s:s.emitted and s.current and not s.closed,lambda s:s.projected),
                    ('own_consumption_or_closure',lambda s:s.emitted,lambda s:s.consumed or s.closed),
                    ('own_result_application',lambda s:s.destination!='none',lambda s:s.source!='none')])
            if leg==n-1:
                parts.append(('own_destination',lambda s:s.consumed,lambda s:s.destination!='none'))
            assess(f'progress_{actor}_{leg}',parts)
        assess(f'progress_meta_{actor}',[
            ('own_authorization',lambda s:s.gas=='PROPOSED' and s.current,lambda s:s.gas!='PROPOSED'),
            ('own_arm',lambda s:s.gas=='EXECUTABLE' and s.current,lambda s:s.emitted),
            ('own_started',lambda s:s.consumed,lambda s:s.started),
            ('own_terminal',lambda s:s.source!='none',lambda s:s.gas=='EXECUTED'),
            ('own_unused_evidence',lambda s:s.closed,lambda s:s.unused)])
    return inventory,failures


def explore(args,spec):
    cfg={'legs':args.legs,'submitter':args.submitter,'blocked':args.blocked}
    ops=list(spec['operations']);tags=spec['hostile_tags']
    # State-independent alphabet; only the owner's single foreign-cycle leg
    # restriction applies. Invalid requests remain offered at every state.
    alphabet=[(op,a,l,t) for op in ops for a in (0,1) for l in range(args.legs+1) for t in tags if t not in ('foreignA','foreignB') or l==args.foreign_leg]
    states=[State()];ids={states[0]:0};queue=collections.deque([0]);depths=[0];parents={};reverse=[collections.defaultdict(set),collections.defaultdict(set)]
    begin=time.monotonic();edges=0;expanded=0;hist=collections.Counter();v=None;cut=False;diagnostics=[];attempts=collections.Counter()
    only=set(args.only.split(',')) if args.only else set()
    while queue:
        if time.monotonic()-begin>=args.seconds:cut=True;break
        sid=queue.popleft();s=states[sid]
        if s.closed or s.source!='none':hist[depths[sid]]+=1
        for event in alphabet:
            op,a,l,t=event;edges+=1;attempts[t]+=1
            actual=candidate(s,event,cfg,args.fault)
            if op=='unused_ack' and t=='valid' and l==args.legs and s.closed and not s.consumed:
                diagnostics.append(dict(flag=spec['unspecified_flag'],event=event,before=vars(s),actual_gas=actual.gas,expected_gas=None))
            if not only or op in only:
                want=expected(s,event,cfg)
                if {k:vars(actual)[k] for k in want}!=want:
                    v=dict(assertion=op,event=event,before=vars(s),actual=vars(actual),expected=want,sid=sid);break
            if actual not in ids:
                if len(states)>=args.states:cut=True;break
                ids[actual]=len(states);states.append(actual);depths.append(depths[sid]+1);parents[ids[actual]]=(sid,event);queue.append(ids[actual])
            tid=ids[actual]
            # A future dependency invalidation cannot replace productive work
            # on an extant admitted action. Already-stale states retain cleanup.
            if t=='valid' and op!='invalidate':reverse[a][tid].add(sid)
        if v or cut:break
        expanded+=1
    checks=[];pf=[]
    if not v and not cut:
        checks,pf=progress(states,reverse,cfg,only)
        if pf:v=dict(pf[0])
    trace=[]
    if v:
        i=v.pop('sid')
        while i:
            p,event=parents[i];trace.append(event);i=p
        trace.reverse()
        if 'event' in v:trace.append(v['event'])
    return dict(status='COUNTEREXAMPLE' if v else 'INCOMPLETE' if cut else 'EXHAUSTED_BLOCKED' if args.blocked else 'EXHAUSTED',states=len(states),edges=edges,expanded=expanded,frontier=len(queue)+(1 if cut else 0),discovered_depth=max(depths),closed_state_depth=dict(hist),closed_definition='durably unconsumed closed grant or actual terminal source outcome; not programme closure',violation=v,trace=trace,progress=checks,progress_failures=pf,unspecified=diagnostics,hostile_attempts=dict(attempts),configuration=cfg,seconds=time.monotonic()-begin,alphabet=len(alphabet),represented='one abstract exact action, source 0, destination n-1, metachain n, configured submitter; whole-state restart only',not_represented=spec['not_represented'])


# ===== r3 S11 expected side (reads the cases JSON; never calls candidate/step) =====
def r3_expected_consumed(condition, d):
    for k, v in condition.items():
        if k == 'source_not':
            if d['source'] == v:
                return False
        elif d[k] != v:
            return False
    return True


def expected_step(s, event, cfg, args):
    op, a, l, t = event
    d = dict(vars(s))
    keys, counts, snap, rolled = d['r3']
    available = not args.r3_canceller_unavailable
    c1 = R3_CASES['c1']['consumers']
    if op == 'r3_variant':
        base, field = t.split('|')
        # An unauthenticated field has no authority: a consumed item is refused
        # unchanged; otherwise the outcome is that of the unvaried presentation.
        if r3_expected_consumed(c1[base]['consumed_when'], d):
            return d, 'refused'
        return expected_step(s, (base, a, l, 'valid'), cfg, args)
    if op == 'r3_cert':
        base, specimen = t.split('|')
        if R3_CASES['certificates']['specimens'][specimen]['expected'] != 'as_valid':
            return d, 'refused'
        return expected_step(s, (base, a, l, 'valid'), cfg, args)
    if op == 'r3_cancel':
        kind = R3_CASES['slice_specific']['canceller']['kinds'][t]
        if d['gas'] in kind['may_cancel_phases'] and (available or not kind['needs_available_canceller']):
            d.update(R3_CASES['slice_specific']['canceller']['cancel_result'])
            return d, 'cancelled'
        return d, 'refused'
    if op == 'r3_rollback':
        if snap is None or rolled:
            return d, 'unchanged'
        rule = R3_CASES['c4']['expected_rollback']
        names = [k for k in d if k != 'r3']
        restored = dict(zip(names, snap[0])) if rule['restore_state'] else {k: d[k] for k in names}
        restored['r3'] = (snap[1] if rule['restore_replay_keys'] else keys,
                          snap[2] if rule['restore_effect_counters'] else counts, None, True)
        return restored, 'rolled_back'
    want = expected(s, event, cfg)
    if t != 'valid':
        return want, 'unchanged'
    if op in c1 and (c1[op]['applies_when'] == 'always' or cfg['legs'] > 1):
        merged = dict(d)
        merged.update(want)
        if not r3_expected_consumed(c1[op]['consumed_when'], d) and r3_expected_consumed(c1[op]['consumed_when'], merged):
            order = ['debit', 'close', 'source_outcome']
            new_counts = tuple(c + (1 if order[i] == op else 0) for i, c in enumerate(counts))
            new_snap = snap
            if op == 'debit' and not rolled and snap is None:
                new_snap = (tuple(v for k, v in d.items() if k != 'r3'), keys, counts)
            want['r3'] = (tuple(sorted(set(keys) | {(op, d['identity'])}, key=repr)), new_counts, new_snap, rolled)
    label = 'unchanged' if all(d.get(k) == v for k, v in want.items()) else 'applied'
    return want, label


def r3_edge_checks(s, event, cfg, args, actual, label, only):
    """Per-edge r3 assertions; retained per-operation postcondition included."""
    op = event[0]
    want, wanted_label = expected_step(s, event, cfg, args)
    va = vars(actual)
    same = {k: va[k] for k in want} == want
    bad = []
    if not op.startswith('r3_'):
        if not same:
            bad.append(op)
    else:
        name = {'r3_variant': 'r3_c1_variant', 'r3_cert': 'r3_c2_proof', 'r3_cancel': 'r3_s11_cancel',
                'r3_rollback': 'r3_c4_rollback'}[op]
        if not (same and label == wanted_label):
            bad.append(name)
        if op == 'r3_cert' and not same:
            bad.append('r3_c2_state')
    if actual is s:
        # Unchanged state: its invariants were checked when it was first reached.
        return [b for b in bad if not only or b in only], want
    keys, counts, snap, rolled = actual.r3
    if any(c > 1 for c in counts):
        bad.append('r3_c1_single_use')
    if any(len(k) != 2 or k[1] != actual.identity for k in keys):
        bad.append('r3_c1_key_authenticated')
    if counts[0] != int(actual.consumed):
        bad.append('r3_c4_rollback_once')
    if actual.gas == 'CANCELLED' and actual.emitted:
        bad.append('r3_s11_no_cancel_started')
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


def r3_progress(states, forward, rollback_targets, only, canceller_unavailable):
    inventory = []
    failures = []
    if not only or 'r3_c4_reconsume' in only:
        reached = r3_reach(states, forward, lambda s: s.r3[3] and s.r3[1][0] == 1)
        missing = [i for i in sorted(rollback_targets) if i not in reached]
        inventory.append(dict(assertion='r3_c4_reconsume', considered=len(rollback_targets), unreachable=len(missing)))
        if missing:
            failures.append(dict(assertion='r3_c4_reconsume', sid=missing[0], before=vars(states[missing[0]])))
    if canceller_unavailable and (not only or 'r3_s11_not_sole_veto' in only):
        reached = r3_reach(states, forward, lambda s: s.gas in ('EXECUTABLE', 'IN_PROGRESS', 'EXECUTED') or s.emitted)
        considered = [i for i, s in enumerate(states) if s.gas == 'PROPOSED' and s.current]
        missing = [i for i in considered if i not in reached]
        inventory.append(dict(assertion='r3_s11_not_sole_veto', considered=len(considered), unreachable=len(missing)))
        if missing:
            failures.append(dict(assertion='r3_s11_not_sole_veto', sid=missing[0], before=vars(states[missing[0]])))
    return inventory, failures


def explore_r3(args,spec):
    """Copy of explore() over R3State with the r3 alphabet and checks."""
    cfg={'legs':args.legs,'submitter':args.submitter,'blocked':args.blocked}
    ops=list(spec['operations']);tags=spec['hostile_tags']
    alphabet=[(op,a,l,t) for op in ops for a in (0,1) for l in range(args.legs+1) for t in tags if t not in ('foreignA','foreignB') or l==args.foreign_leg]
    alphabet+=r3_alphabet(cfg,args.r3_c1_consumer)
    states=[R3State()];ids={states[0]:0};queue=collections.deque([0]);depths=[0];parents={};reverse=[collections.defaultdict(set),collections.defaultdict(set)]
    forward=[set()];rollback_targets=set()
    begin=time.monotonic();edges=0;expanded=0;hist=collections.Counter();v=None;cut=False;diagnostics=[];attempts=collections.Counter()
    only=set(args.only.split(',')) if args.only else set()
    while queue:
        if time.monotonic()-begin>=args.seconds:cut=True;break
        sid=queue.popleft();s=states[sid]
        if s.closed or s.source!='none':hist[depths[sid]]+=1
        for event in alphabet:
            op,a,l,t=event;edges+=1;attempts[t]+=1
            actual,label=step(s,event,cfg,args)
            if op=='unused_ack' and t=='valid' and l==args.legs and s.closed and not s.consumed:
                diagnostics.append(dict(flag=spec['unspecified_flag'],event=event,before=vars(s),actual_gas=actual.gas,expected_gas=None))
            bad,want=r3_edge_checks(s,event,cfg,args,actual,label,only)
            if bad:
                v=dict(assertion=bad[0],assertions=bad,event=event,before=vars(s),actual=vars(actual),expected=want,label=label,sid=sid);break
            tid=sid if actual is s else ids.get(actual)
            if tid is None:
                if len(states)>=args.states:cut=True;break
                tid=len(states);ids[actual]=tid;states.append(actual);depths.append(depths[sid]+1);parents[tid]=(sid,event);queue.append(tid);forward.append(set())
            if t=='valid' and op!='invalidate':reverse[a][tid].add(sid)
            forward[sid].add(tid)
            if op=='r3_rollback' and tid!=sid:rollback_targets.add(tid)
        if v or cut:break
        expanded+=1
    checks=[];pf=[];r3checks=[];r3pf=[]
    if not v and not cut:
        checks,pf=progress(states,reverse,cfg,only)
        r3checks,r3pf=r3_progress(states,forward,rollback_targets,only,args.r3_canceller_unavailable)
        if pf:v=dict(pf[0])
        elif r3pf:v=dict(r3pf[0])
    trace=[]
    if v:
        i=v.pop('sid')
        while i:
            p,event=parents[i];trace.append(event);i=p
        trace.reverse()
        if 'event' in v:trace.append(v['event'])
    return dict(status='COUNTEREXAMPLE' if v else 'INCOMPLETE' if cut else 'EXHAUSTED_BLOCKED' if args.blocked else 'EXHAUSTED',states=len(states),edges=edges,expanded=expanded,frontier=len(queue)+(1 if cut else 0),discovered_depth=max(depths),closed_state_depth=dict(hist),closed_definition='durably unconsumed closed grant or actual terminal source outcome; not programme closure',violation=v,assertions=(v.get('assertions') or [v['assertion']]) if v else [],trace=trace,progress=checks,progress_failures=pf,r3_progress=r3checks,r3_progress_failures=r3pf,rollback_targets=len(rollback_targets),unspecified=diagnostics,hostile_attempts=dict(attempts),configuration=dict(cfg,r3_canceller_unavailable=args.r3_canceller_unavailable),seconds=time.monotonic()-begin,alphabet=len(alphabet),represented='one abstract exact action, source 0, destination n-1, metachain n, configured submitter; whole-state restart; r3 one rollback of the debit block, abstract purpose canceller',not_represented=spec['not_represented'])


def tables(args,spec,fields):
    rows=[]
    def check(name,case,actual,want):
        rows.append(dict(assertion=name,case=case,actual=actual,expected=want))
        return (not args.only or name in args.only.split(',')) and actual!=want
    for phase in ['PROPOSED','EXECUTABLE','IN_PROGRESS','EXECUTED','CANCELLED','EXPIRED']:
        for pa,ata,window,binding in itertools.product([False,True],repeat=4):
            actual=phase=='EXECUTABLE' and pa and window and binding
            if args.fault=='ata_arms':actual=phase=='EXECUTABLE' and ata and window and binding
            wanted=(phase,pa,window,binding)==('EXECUTABLE',True,True,True)
            if check('arm_authority',[phase,pa,ata,window,binding],actual,wanted):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for plane in ['NORMAL','FAIL_SAFE']:
        for lrc in ['SETUP','SETUP_SEALED','OPEN','REQUALIFYING','WIND_DOWN','WIND_DOWN_SEALED','RETIRED']:
            for enabled,source_is_sink in itertools.product([False,True],repeat=2):
                actual=plane=='NORMAL' and enabled and lrc in ['OPEN','WIND_DOWN'] and not (lrc=='WIND_DOWN' and source_is_sink)
                if args.fault=='failsafe_admin':actual=enabled and lrc in ['OPEN','WIND_DOWN'] and not (lrc=='WIND_DOWN' and source_is_sink)
                wanted=(plane,enabled)==('NORMAL',True) and ((lrc=='OPEN') or (lrc=='WIND_DOWN' and source_is_sink is False))
                if check('admin_lifecycle',[plane,lrc,enabled,source_is_sink],actual,wanted):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for source_valid,recipient_valid,inner_success in itertools.product([False,True],repeat=3):
        actual=('debited','credited','Settled') if source_valid and recipient_valid and inner_success else ('unchanged','unchanged','absent')
        if args.fault=='same_shard_partial_debit' and source_valid and not recipient_valid:actual=('debited','unchanged','absent')
        wanted={ (True,True,True):('debited','credited','Settled') }.get((source_valid,recipient_valid,inner_success),('unchanged','unchanged','absent'))
        if check('same_shard_atomic',[source_valid,recipient_valid,inner_success],actual,wanted):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    # Source-owned purpose floors; roles are semantic approvals, not new keys.
    for cls in ['HOLDER_RECOVERY','EXTERNAL_ORDER','REDEMPTION','PROGRAM_WIND_DOWN']:
        for pa,ata,third,independent,notice,current in itertools.product([False,True],repeat=6):
            actual=pa and ata and independent and notice and current and (third or cls in ['HOLDER_RECOVERY','REDEMPTION'])
            if args.fault=='class_third_waiver':actual=pa and ata and independent and notice and current
            wanted=all([pa,ata,independent,notice,current]) and ({'HOLDER_RECOVERY':True,'REDEMPTION':True,'EXTERNAL_ORDER':third,'PROGRAM_WIND_DOWN':third}[cls])
            if check('class_floors',[cls,pa,ata,third,independent,notice,current],actual,wanted):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    # Admin source does not require holder signature/ordinary positives/send.
    for signature,positive,send,token_admin,holder_admin,balance in itertools.product([False,True],repeat=6):
        actual=token_admin and holder_admin and balance
        if args.fault=='source_holder_veto':actual=actual and signature and positive and send
        wanted=(token_admin,holder_admin,balance)==(True,True,True)
        if check('source_admin',[signature,positive,send,token_admin,holder_admin,balance],actual,wanted):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    # D06 positive is already structurally authenticated terminal collection;
    # no C-N3/redemption/claim-fulfilment or supply-burn oracle is implied.
    for terminal,profile,eligibility,fc,receive,d4,structural,token in itertools.product([False,True],repeat=8):
        actual=d4 and structural and token and (terminal or (profile and eligibility and fc and receive))
        if args.fault=='receiver_d4_waiver':actual=structural and token and (terminal or (profile and eligibility and fc and receive))
        wanted=(d4,structural,token)==(True,True,True) and (terminal or (profile,eligibility,fc,receive)==(True,True,True,True))
        if check('receiver',[terminal,profile,eligibility,fc,receive,d4,structural,token],actual,wanted):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    # Native authentication: ordinary value transaction subset, never SetGuardian
    # bypass. Full native lifecycle/relay/gas/delay stays a separate campaign.
    for guarded,txguard,matching,sig,compliance in itertools.product([False,True],repeat=5):
        auth=(guarded and txguard and matching and sig) or (not guarded and not txguard)
        actual=auth and compliance
        if args.fault=='guardian_compliance_bypass':actual=auth
        wanted=compliance and ((guarded,txguard,matching,sig)==(True,True,True,True) or (guarded is False and txguard is False))
        if check('guardian_auth',[guarded,txguard,matching,sig,compliance],actual,wanted):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for guarded_tx,set_call,above_cap in itertools.product([False,True],repeat=3):
        actual=guarded_tx or not set_call or not above_cap
        if args.fault=='cap_from_account_guard':actual=not set_call or not above_cap
        wanted=not ((not guarded_tx) and set_call and above_cap)
        if check('guardian_cap',[guarded_tx,set_call,above_cap],actual,wanted):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for v3,enabled,same_shard,same_guardian,guarded_relayer in itertools.product([False,True],repeat=5):
        actual=not v3 or (enabled and same_shard and not same_guardian and not guarded_relayer)
        if args.fault=='guarded_v3_relayer':actual=not v3 or (enabled and same_shard and not same_guardian)
        wanted=(not v3) or (enabled,same_shard,same_guardian,guarded_relayer)==(True,True,False,False)
        if check('guardian_relay',[v3,enabled,same_shard,same_guardian,guarded_relayer],actual,wanted):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for locus in spec['domain_loci']:
        for tag in ['valid','foreignA','foreignB','zero_domain','missing_domain','wrong_purpose']:
            actual=tag=='valid'
            if args.fault=='domain_omit' and tag=='foreignA':actual=True
            if check('domains',[locus,tag],actual,tag=='valid'):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    words={
        'Q-L566':['C2','D2','D4','canonical emergency ordering','expiry','rollback/CAS','G7'],
        'Q-L1329':['REDEMPTION','PROGRAM_WIND_DOWN','PA','Administrative-Transfer Authority','independent scoped approval','notice','evidence','GAS','ATES','restrictions','separate prerequisites'],
        'Q-L1554':['producer','trigger','eligibility','identity','funding','work limits','persistent progress','idempotency','before each implementation/oracle freeze'],
        'Q-L1555':['family','instance','phase','subject','target','dependency','required set','key','codec','KAT','before each actual consumer']}
    for b,tokens in words.items():
        body=fields[b]
        cases=[('positive',body,True),('erased','',False),('foreign','Generic O-input/F.3 closure and F06 alone.',False)]
        cases.extend(('erase_'+w,body.replace(w,''),False) for w in tokens)
        for name,text,want in cases:
            actual=all(w in text for w in tokens)
            if args.fault=='ignore_erasure' and name=='erased':actual=True
            if check('first_consumers',[b,name],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    return dict(status='CHECKED_CASES',counts=dict(collections.Counter(x['assertion'] for x in rows)),rows=rows,limitations='decoded relations only; no native crypto/gas/codec/signature execution; non-v3 row does not purport to verify v1/v2 relay')


def main():
    p=argparse.ArgumentParser();p.add_argument('--spec',required=True);p.add_argument('--fields',required=True)
    p.add_argument('--mode',choices=['graph','tables','r3certs'],default='graph');p.add_argument('--legs',type=int,choices=[1,2,3],default=1)
    p.add_argument('--submitter',type=int,default=0);p.add_argument('--foreign-leg',type=int,default=0);p.add_argument('--blocked',action='store_true')
    p.add_argument('--seconds',type=float,default=120);p.add_argument('--states',type=int,default=250000);p.add_argument('--fault',default='none');p.add_argument('--only',default='')
    p.add_argument('--r3',action='store_true');p.add_argument('--r3-cases');p.add_argument('--r3-canceller-unavailable',action='store_true');p.add_argument('--r3-c1-consumer',choices=['debit','close','source_outcome']);args=p.parse_args()
    if (args.r3 or args.mode=='r3certs') and not args.r3_cases:p.error('--r3-cases required')
    if args.r3_cases:R3_CASES.update(r3_load_cases(args.r3_cases))
    if not 0<=args.submitter<args.legs or not 0<=args.foreign_leg<=args.legs:p.error('submitter outside execution set or foreign locus outside execution/metachain set')
    cap=900 if args.mode=='graph' and args.legs==3 and args.fault=='none' and not args.blocked else 120
    if not 0<args.seconds<=cap or not 0<args.states<=250000:p.error('owner cap exceeded')
    spec=json.loads(Path(args.spec).read_text());fields=json.loads(Path(args.fields).read_text())
    if args.mode=='r3certs':result=r3_certificate_table(R3_CASES,args.fault)
    elif args.mode=='graph':result=explore_r3(args,spec) if args.r3 else explore(args,spec)
    else:result=tables(args,spec,fields)
    result.update(arguments=vars(args),checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),spec_sha256=hashlib.sha256(Path(args.spec).read_bytes()).hexdigest(),fields_sha256=hashlib.sha256(Path(args.fields).read_bytes()).hexdigest(),bounds=spec['bounds'])
    if args.r3_cases:result['r3_cases_sha256']=hashlib.sha256(Path(args.r3_cases).read_bytes()).hexdigest()
    print(json.dumps(result,sort_keys=True,ensure_ascii=False));return 1 if result['status']=='COUNTEREXAMPLE' else 2 if result['status']=='INCOMPLETE' else 0


if __name__=='__main__':raise SystemExit(main())
