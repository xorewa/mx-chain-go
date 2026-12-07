#!/usr/bin/env python3
"""S9 decoded contract extension to S2/S3, not a native implementation.

Standard library only. No installation/network/product execution.
Every case: <=250000 states and <=120 s; <=900 s only for healthy three-leg
graphs. One foreign A-B-A leg per run. Cutoff means INCOMPLETE, never proof.
Expected tables precede this source. Transition code never calls the oracle.

r3 (7 Dec 2026): byte copy of the retained checker
qualification/tools/sec05/sp2_17_slice9_check.py (SHA-256
8623ed9c527011433b4d422ef877dbc95c43dcd8e060c36b28c177f2849ba261) extended with
executable defensive cases C-1, C-2 and C-4 from
evidence/f_lanes/SP2-17_HOSTILE_ADEQUACY_REVIEW.md. Without --r3 the retained
relation, alphabet and outputs are unchanged, except that a COUNTEREXAMPLE now
exits 1 (the retained checker exited 0). With --r3 --r3-cases PATH the admin
graph adds unauthenticated-field variants (C-1), certificate/proof specimens
(C-2) and one block replacement after an application (C-4); --mode local adds
the PA-specimen table; --mode r3certs runs the bounded proof-admission table.
Expected r3 outcomes come from the cases JSON, never from transition code.
"""
import argparse
import collections
import hashlib
import itertools
import json
from pathlib import Path
import sys
import time
from typing import NamedTuple


class Leg(NamedTuple):
    role: int
    applied: bool = False
    applications: int = 0
    final: bool = False
    ack: bool = False
    bit: bool = False


class Effect(NamedTuple):
    origin: int                 # 0 absent, 1 provisional, 2 canonical, 3 replaced
    opened: bool
    closed: bool
    legs: tuple


class State(NamedTuple):
    effects: tuple
    cycle: int = 0
    lost: bool = False
    replaced: bool = False


ADMIN_PROPERTIES = {'admit':'admin_admit','origin':'admin_origin','apply':'admin_apply',
    'final':'admin_final','ack':'admin_ack','reemit':'admin_reemit','close':'admin_close',
    'replace':'admin_replacement','lose':'admin_loss','foreign_a':'admin_foreign',
    'foreign_b':'admin_foreign','restart':'admin_restart','delay':'admin_delay'}


SAFETY = {
    'omit_open': 'admin_admit', 'finalize_drops_open': 'admin_origin',
    'omit_identity': 'admin_apply', 'finalize_drops_write': 'admin_final',
    'wrong_ack_bit': 'admin_ack', 'reemit_mutates': 'admin_reemit',
    'partial_ack_close': 'admin_close', 'lost_ack_closes': 'admin_loss',
    'foreign_counts_as_own': 'admin_foreign', 'restart_loses_identity': 'admin_restart',
    'replacement_drops_other': 'admin_replacement', 'timeout_closes': 'admin_delay',
    'accept_copied_origin': 'admin_apply', 'accept_early_origin': 'admin_apply',
    'accept_bad_binding': 'admin_apply', 'accept_unfunded': 'admin_apply',
    'accept_bad_ack': 'admin_ack', 'reapply_cycle': 'admin_apply',
    'local_skip_context': 'local_decision', 'local_skip_authority': 'local_decision',
    'local_skip_account': 'local_decision', 'local_skip_binding': 'local_decision',
    'local_skip_schema': 'local_decision', 'local_skip_mutable': 'local_decision',
    'local_skip_native_role': 'local_decision', 'local_skip_capability': 'local_decision',
    'local_skip_funding': 'local_decision', 'local_skip_history': 'local_decision',
    'local_skip_restriction_clear': 'local_decision', 'local_skip_plane_normal': 'local_decision',
    'local_skip_native_admitted': 'local_decision', 'local_skip_lifecycle': 'local_decision',
    'ignore_implicit_creator': 'local_decision', 'grant_requires_preheld': 'local_decision',
    'drop_implicit_creator': 'local_fields', 'partial_local_failure': 'local_atomic',
    'invent_local_envelope': 'local_carrier', 'forge_manager_caller': 'local_manager',
    'principal_change': 'local_preservation', 'deny_dynamic_zero': 'local_record',
    'synthesize_sender_record': 'local_record', 'equal_round_keeps_current': 'native_copy',
    'pretend_global_propagation': 'native_copy',
    'borrow_other_actor_role': 'role_use_binding',
    'target_implies_installed_role': 'role_use_binding',
    'replacement_drops_foreign': 'admin_replacement',
}
DOMAIN_LOCI = ('PA_certificate','GAS_action','privileged_account_proof',
               'current_CEB_context','prepared_CEB_context','ADMINOP_identity',
               'admin_leg_identity','ADMIN_CONTEXT_identity','OpenEffect_commitment',
               'canonical_envelope','matching_ACK')
for _locus in DOMAIN_LOCI:
    SAFETY['ignore_domain_'+_locus] = 'domain_binding'


def set_effect(s, a, effect):
    return s._replace(effects=s.effects[:a]+(effect,)+s.effects[a+1:])


def set_leg(s, a, j, leg):
    effect=s.effects[a]
    return set_effect(s,a,effect._replace(legs=effect.legs[:j]+(leg,)+effect.legs[j+1:]))


def initial(n, action):
    before=0 if action=='grant' else 1
    return State(tuple(Effect(0,False,False,tuple(Leg(before) for _ in range(n))) for _ in range(2)))


def alphabet(n, spec):
    # Deliberately independent of all state and guards. Hostile/duplicate attempts
    # occur at every reachable state, including absent, noncanonical and closed.
    ev=[]
    for a in range(2):
        for kind in ('admit','origin','close','replace'):
            for tag in spec['admin_tags']:
                ev.append((kind,a,0,tag))
        for j in range(n):
            for kind in ('apply','final','ack','reemit'):
                for tag in spec['admin_tags']:
                    ev.append((kind,a,j,tag))
            ev.append(('lose',a,j,'valid'))
    ev += [('foreign_b',0,0,'valid'),('foreign_a',0,0,'valid'),
           ('restart',0,0,'valid'),('delay',0,0,'valid'),('delay',1,0,'valid')]
    return tuple(ev)


def admin_step(s, ev, args):
    kind,a,j,tag=ev
    f=args.fault
    if tag!='valid':
        mutation_can_override=((kind=='apply' and f in ('accept_copied_origin','accept_bad_binding','accept_unfunded')) or
                               (kind=='ack' and f=='accept_bad_ack'))
        if not mutation_can_override:return s
    before=0 if args.action=='grant' else 1
    after=1-before
    e=s.effects[a];l=e.legs[j]
    # Per-stage stalls change no safety obligation. Progress must detect them.
    if f==f'stall_source_{a}' and kind=='origin':return s
    if f==f'stall_leg_{a}_{j}' and kind in ('apply','reemit','ack'):return s
    if f==f'stall_close_{a}' and kind=='close':return s
    if kind in ('restart','delay'):
        if f=='restart_loses_identity' and kind=='restart':
            for ai,ef in enumerate(s.effects):
                for ji,le in enumerate(ef.legs):
                    if le.applied:return set_leg(s,ai,ji,le._replace(applied=False))
        if f=='timeout_closes' and kind=='delay' and e.opened:
            return set_effect(s,a,e._replace(opened=False,closed=True))
        return s
    if kind.startswith('foreign_'):
        a,j=args.foreign_actor,args.foreign_leg;e=s.effects[a];l=e.legs[j]
        if kind=='foreign_b' and s.cycle==0:
            return set_leg(s,a,j,l._replace(role=after,applied=True if f=='foreign_counts_as_own' else l.applied))._replace(cycle=1)
        if kind=='foreign_a' and s.cycle==1:
            return set_leg(s,a,j,l._replace(role=before))._replace(cycle=2)
        return s
    if kind=='lose':
        if s.lost or not l.final or not l.ack or l.bit:return s
        t=set_leg(s,a,j,l._replace(ack=False))._replace(lost=True)
        if f=='lost_ack_closes':t=set_effect(t,a,t.effects[a]._replace(opened=False,closed=True))
        return t
    good=tag=='valid'
    if kind=='apply':
        if tag=='copiedOrigin' and f=='accept_copied_origin':good=True
        if tag in ('wrongPayload','wrongCEB','wrongGAS','wrongPlan','wrongShard','wrongAccount','wrongPredecessor','wrongResult','nativeSenderIsManager','nativeSenderIsUser') and f=='accept_bad_binding':good=True
        if tag=='noFunding' and f=='accept_unfunded':good=True
    if kind=='ack' and tag not in ('valid','innerFailure') and f=='accept_bad_ack':good=True
    if not good:return s
    if kind=='admit':
        if e.origin or e.opened or e.closed:return s
        return set_effect(s,a,e._replace(origin=1,opened=f!='omit_open'))
    if kind=='origin':
        if e.origin!=1:return s
        return set_effect(s,a,e._replace(origin=2,opened=False if f=='finalize_drops_open' else e.opened))
    if kind=='apply':
        if (e.origin!=2 and f!='accept_early_origin') or not e.opened or e.closed:return s
        if l.applied:
            if f=='reapply_cycle' and l.role==before:
                return set_leg(s,a,j,l._replace(role=after,applications=l.applications+1))
            if l.role!=after:return s
            return set_leg(s,a,j,l._replace(ack=True))
        if l.role!=before:return s
        return set_leg(s,a,j,l._replace(role=after,applied=f!='omit_identity',applications=l.applications+1,ack=True))
    if kind=='final':
        if not l.applied or l.final:return s
        return set_leg(s,a,j,l._replace(final=True,role=before if f=='finalize_drops_write' else l.role))
    if kind=='reemit':
        if not e.opened or e.origin!=2 or not l.applied or not l.final or l.role!=after:return s
        return set_leg(s,a,j,l._replace(ack=True,applications=l.applications+1 if f=='reemit_mutates' else l.applications))
    if kind=='ack':
        if not e.opened or e.closed or not l.applied or not l.final or not l.ack:return s
        # The mutant changes the bound bit even in the one-leg case by erasing it.
        if f=='wrong_ack_bit':
            if len(e.legs)>1:
                target=(j+1)%len(e.legs)
                return set_leg(s,a,target,e.legs[target]._replace(bit=True))
            return set_leg(s,a,j,l._replace(bit=True,ack=False))
        return set_leg(s,a,j,l._replace(bit=True))
    if kind=='close':
        if not e.opened or e.closed:return s
        enough=any(x.bit for x in e.legs) if f=='partial_ack_close' else all(x.bit for x in e.legs)
        if not enough:return s
        return set_effect(s,a,e._replace(opened=False,closed=True))
    if kind=='replace':
        if s.replaced or e.origin!=1:return s
        # No canonical shard application can depend on this provisional origin.
        # Its replacement cannot erase independently changed destination roles.
        legs=e.legs
        if f=='replacement_drops_foreign':legs=tuple(Leg(before) for _ in e.legs)
        t=set_effect(s,a,Effect(3,False,False,legs))._replace(replaced=True)
        if f=='replacement_drops_other':
            other=1-a
            t=set_effect(t,other,Effect(0,False,False,tuple(Leg(before) for _ in t.effects[other].legs)))
        return t
    raise ValueError(kind)


def admin_expected(s,ev,args,spec):
    """Independent expected relation. No transition helper or guard is called.

    Reconstructs tuples explicitly from the specification table and prestate.
    Enabled stages may stutter: existential progress assertions disallow a wedge.
    """
    kind,a,j,tag=ev
    prop=ADMIN_PROPERTIES[kind]
    if kind in ('restart','delay'):return prop,s,False
    # Read expectations from a separately authored table, not admin_step's test.
    if kind not in ('foreign_a','foreign_b','lose') and not spec['admin_tag_expectations'][tag]:return prop,s,False
    before=spec['role_before'][args.action];after=spec['role_after'][args.action]
    effects=list(s.effects);cycle=s.cycle;lost=s.lost;replaced=s.replaced
    if kind.startswith('foreign_'):a,j=args.foreign_actor,args.foreign_leg
    e=effects[a];legs=list(e.legs);v=list(legs[j]);phase,opened,closed=e[:3]
    enabled=False
    if kind=='admit' and (phase,opened,closed)==(0,False,False):phase=1;opened=True;enabled=True
    elif kind=='origin' and phase==1:phase=2;enabled=True
    elif kind=='apply' and phase==2 and opened and not closed:
        if v[1] and v[0]==after:v[4]=True;enabled=True
        elif not v[1] and v[0]==before:v=[after,True,v[2]+1,v[3],True,v[5]];enabled=True
    elif kind=='final' and v[1] and not v[3]:v[3]=True;enabled=True
    elif kind=='reemit' and opened and phase==2 and v[1] and v[3] and v[0]==after:v[4]=True;enabled=True
    elif kind=='ack' and opened and not closed and v[1] and v[3] and v[4]:v[5]=True;enabled=True
    elif kind=='close' and opened and not closed and all(x.bit for x in legs):opened=False;closed=True;enabled=True
    elif kind=='replace' and not replaced and phase==1:
        phase=3;opened=False;closed=False;replaced=True;enabled=True
    elif kind=='lose' and not lost and v[3] and v[4] and not v[5]:v[4]=False;lost=True;enabled=True
    elif kind=='foreign_b' and cycle==0:v[0]=after;cycle=1;enabled=True
    elif kind=='foreign_a' and cycle==1:v[0]=before;cycle=2;enabled=True
    if not enabled:return prop,s,False
    if kind!='replace':legs[j]=Leg(*v)
    effects[a]=Effect(phase,opened,closed,tuple(legs))
    return prop,State(tuple(effects),cycle,lost,replaced),kind in ('admit','origin','apply','final','ack','reemit','close')


def progress(states,edges,n,after):
    """Reverse-reachability, per actor and leg, under restored prerequisites.

    Separate stage claims avoid mistaking one actor/leg's progress for another's.
    No fairness or universal termination is inferred from this existential test.
    """
    reverse=[[] for _ in states]
    for i,targets in enumerate(edges):
        for j in targets:reverse[j].append(i)
    failures=[];inventory=[];blocked={}
    for a in range(2):
        properties=[(f'progress_source_{a}',lambda s,a=a:s.effects[a].origin==2,lambda s,a=a:s.effects[a].origin==1),
                    (f'progress_close_{a}',lambda s,a=a:s.effects[a].closed,lambda s,a=a:s.effects[a].origin==2 and s.effects[a].opened and all(x.bit for x in s.effects[a].legs))]
        for j in range(n):
            properties.append((f'progress_leg_{a}_{j}',lambda s,a=a,j=j:s.effects[a].legs[j].bit,
                lambda s:True))
        for name,target,relevant in properties:
            seen={i for i,s in enumerate(states) if target(s)};q=collections.deque(seen)
            while q:
                for prev in reverse[q.popleft()]:
                    if prev not in seen:seen.add(prev);q.append(prev)
            considered=0
            for i,s in enumerate(states):
                if name.startswith('progress_leg_'):
                    j=int(name.rsplit('_',1)[1]);e=s.effects[a];l=e.legs[j]
                    # Exact actual role-result prerequisite; mismatching already-
                    # applied legs without an ACK are not claimed recoverable.
                    applicable=e.origin==2 and e.opened and (not l.applied or l.ack or l.role==after)
                    if e.origin==2 and e.opened and not applicable:blocked[name]=blocked.get(name,0)+1
                else:applicable=relevant(s)
                if applicable:
                    considered+=1
                    if i not in seen:
                        failures.append(dict(assertion=name,state_index=i,state=s));break
            inventory.append(dict(assertion=name,considered_states=considered))
    return failures,inventory,blocked


def role_can_use(s,a,j,life,tag,fault):
    installed=s.effects[a].legs[j].role==1
    if fault=='borrow_other_actor_role':installed=s.effects[1-a].legs[j].role==1
    if fault=='target_implies_installed_role':installed=True
    return installed and life in ('SETUP','OPEN') and tag=='valid'


def graph(args,spec):
    if getattr(args,'r3',False):return graph_r3(args,spec)
    start=time.monotonic();root=initial(args.legs,args.action);states=[root];index={root:0};queue=collections.deque([0]);edges=[];parent=[None];depth=[0]
    events=alphabet(args.legs,spec);expanded=-1;edge_count=0;closed=collections.Counter();max_expanded=0;role_probes=0
    while queue:
        if time.monotonic()-start>=args.seconds:
            return dict(status='INCOMPLETE',reason='time cap',states=len(states),frontier=len(queue),edges=edge_count,closed_state_depth=dict(closed),max_expanded_depth=max_expanded)
        i=queue.popleft();s=states[i];targets=set();expanded=i;max_expanded=max(max_expanded,depth[i])
        if all(e.closed or e.origin==3 for e in s.effects):closed[depth[i]]+=1
        for ev in events:
            t=admin_step(s,ev,args);prop,expected,stutter=admin_expected(s,ev,args,spec);edge_count+=1
            if t!=expected and not (stutter and t==s):
                trace=[];cursor=i
                while parent[cursor] is not None:
                    prev,event=parent[cursor];trace.append(event);cursor=prev
                return dict(status='COUNTEREXAMPLE',assertions=[prop],trace=list(reversed(trace))+[ev],prestate=s,actual=t,expected=expected,states=len(states),edges=edge_count,frontier=len(queue)+1,closed_state_depth=dict(closed),max_expanded_depth=max_expanded)
            if t not in index:
                if len(states)>=args.max_states:return dict(status='INCOMPLETE',reason='state cap',states=len(states),frontier=len(queue)+1,edges=edge_count,closed_state_depth=dict(closed),max_expanded_depth=max_expanded)
                index[t]=len(states);states.append(t);depth.append(depth[i]+1);parent.append((i,ev));queue.append(index[t])
            targets.add(index[t])
        # Connect the admin target's actual role state to the role-consuming
        # metadata account, at every state. Hostile attempts are never filtered.
        for a,j,life,tag in itertools.product(range(2),range(args.legs),spec['metadata_lifecycle'],('valid','wrongAccount','copiedOrigin','wrongDomain')):
            actual=role_can_use(s,a,j,life,tag,args.fault)
            expected=(s.effects[a].legs[j].role==1 and spec['metadata_lifecycle'][life] and spec['admin_tag_expectations'][tag])
            role_probes+=1
            if actual!=expected:
                trace=[];cursor=i
                while parent[cursor] is not None:
                    prev,event=parent[cursor];trace.append(event);cursor=prev
                return dict(status='COUNTEREXAMPLE',assertions=['role_use_binding'],trace=list(reversed(trace))+[('use',a,j,tag,life)],prestate=s,actual=actual,expected=expected,states=len(states),edges=edge_count,frontier=len(queue)+1,closed_state_depth=dict(closed),max_expanded_depth=max_expanded,role_use_probes=role_probes)
        edges.append(targets)
    failures,inventory,blocked=progress(states,edges,args.legs,spec['role_after'][args.action])
    result=dict(status='COUNTEREXAMPLE' if failures else 'EXHAUSTED',states=len(states),edges=edge_count,frontier=0,max_discovered_depth=max(depth),max_expanded_depth=max_expanded,closed_state_depth=dict(closed),progress=inventory,blocked_by_missing_current_result=blocked,elapsed_seconds=time.monotonic()-start,role_use_probes=role_probes)
    if time.monotonic()-start>args.seconds:
        result.update(status='INCOMPLETE',reason='time cap during progress check')
    if failures:result.update(assertions=sorted({x['assertion'] for x in failures}),counterexamples=failures)
    return result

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


# ===== r3 S9 defensive extension: C-1, C-2, C-4 (transition side) =====
R3_CASES = {}
R3_C1_FAULTS = ('r3_key_from_unbound', 'r3_skip_duplicate_check')
R3_C4_FAULTS = ('r3_rollback_keeps_key', 'r3_rollback_keeps_effect')
R3_ASSERTIONS = ('r3_c1_variant', 'r3_c1_single_use', 'r3_c1_key_authenticated', 'r3_c2_proof',
                 'r3_c2_state', 'r3_c2_local', 'r3_c4_once', 'r3_c4_progress')
R3_CERT_ROSTER = {'admit': 'authority', 'origin': 'consensus', 'ack': 'consensus'}


class R3State(NamedTuple):
    effects: tuple
    cycle: int = 0
    lost: bool = False
    replaced: bool = False
    r3: tuple = ()   # (consumed keys, counts per (actor, leg, apply/ack), snapshot, rolled, rolled leg)


def r3_base(s):
    return State(s.effects, s.cycle, s.lost, s.replaced)


def r3_with(base, r3):
    return R3State(base.effects, base.cycle, base.lost, base.replaced, r3)


def r3_initial(args):
    return r3_with(initial(args.legs, args.action), ((), (0,) * (4 * args.legs), None, False, None))


def r3_alphabet(args):
    """Static r3 events; no state or guard is inspected."""
    ev = []
    for a in range(2):
        for j in range(args.legs):
            for base in ('apply', 'ack'):
                for field in R3_CASES['c1']['consumers'][base]['unbound_fields']:
                    ev.append(('r3_variant', a, j, base + '|' + field))
        for base in ('admit', 'origin', 'ack'):
            roster = R3_CERT_ROSTER[base]
            for j in (range(args.legs) if base == 'ack' else (0,)):
                for specimen in sorted(R3_CASES['certificates']['specimen_data'][roster]):
                    ev.append(('r3_cert', a, j, base + '|' + specimen))
    ev.append(('r3_rollback', 0, 0, 'valid'))
    return tuple(ev)


def r3_key(base, a, j, field, fault):
    """Transition-side consumption key: authenticated effect/leg identity only."""
    key = (base, a, j)
    if fault == 'r3_key_from_unbound':
        key = key + (field,)
    return key


def r3_union(keys, key):
    return tuple(sorted(set(keys) | {key}, key=repr))


def r3_bump(r3, legs, a, j, base, key):
    consumed, counts, snap, rolled, rb = r3
    slot = (a * legs + j) * 2 + (0 if base == 'apply' else 1)
    return (r3_union(consumed, key), counts[:slot] + (counts[slot] + 1,) + counts[slot + 1:], snap, rolled, rb)


def r3_consume(s, ev, args, field):
    """Retained admin_step plus durable consumption record and rollback snapshot."""
    kind, a, j, tag = ev
    f = args.fault
    if kind == 'apply':
        l = s.effects[a].legs[j]
        # The durable applied record is authoritative: a recorded key refuses.
        if r3_key('apply', a, j, field, f) in s.r3[0] and not l.applied:
            return s
    t = admin_step(s, ev, args)
    if t is s:
        return s
    if kind in ('apply', 'ack'):
        l0 = s.effects[a].legs[j]
        l1 = t.effects[a].legs[j]
        if kind == 'apply' and not l0.applied and l1.applied:
            r3 = r3_bump(t.r3, args.legs, a, j, 'apply', r3_key('apply', a, j, field, f))
            if not r3[3] and (a, j) == (args.r3_rollback_actor, args.r3_rollback_leg):
                if args.r3_rollback_scope == 'chain':
                    snapshot = (r3_base(s), s.r3[0], s.r3[1], (a, j))
                else:
                    snapshot = ('block', l0, None, (a, j))
                r3 = (r3[0], r3[1], snapshot, r3[3], r3[4])
            t = t._replace(r3=r3)
        if kind == 'ack' and not l0.bit and l1.bit:
            t = t._replace(r3=r3_bump(t.r3, args.legs, a, j, 'ack', r3_key('ack', a, j, field, f)))
    if kind == 'final' and t.r3[2] is not None and t.r3[2][3] == (a, j) and t.effects[a].legs[j].final:
        # A final application can no longer be replaced: the snapshot is dropped.
        t = t._replace(r3=(t.r3[0], t.r3[1], None, t.r3[3], t.r3[4]))
    return t


R3_ADMIT_CACHE = {}


def r3_step(s, ev, args):
    kind, a, j, tag = ev
    if not kind.startswith('r3_'):
        return r3_consume(s, ev, args, None)
    f = args.fault
    consumed, counts, snap, rolled, rb = s.r3
    if kind == 'r3_rollback':
        # Replace the non-final block holding the selected leg's application and
        # its descendants (snapshot exists only until that application is final).
        if snap is None or rolled:
            return s
        if snap[0] == 'block':
            # Only the consuming block is replaced; independent later blocks are
            # re-included by the replacement chain.
            _, pre_leg, _, (ra, rj) = snap
            slot = (ra * args.legs + rj) * 2
            keys = consumed if f == 'r3_rollback_keeps_key' else tuple(k for k in consumed if k[:3] != ('apply', ra, rj))
            base = s if f == 'r3_rollback_keeps_effect' else set_leg(s, ra, rj, pre_leg)
            return r3_with(r3_base(base), (keys, counts[:slot] + (counts[slot] - 1,) + counts[slot + 1:], None, True, (ra, rj)))
        pre_base, pre_consumed, pre_counts, leg_id = snap
        keys = consumed if f == 'r3_rollback_keeps_key' else pre_consumed
        base = r3_base(s) if f == 'r3_rollback_keeps_effect' else pre_base
        return r3_with(base, (keys, pre_counts, None, True, leg_id))
    if kind == 'r3_variant':
        base, field = tag.split('|')
        l = s.effects[a].legs[j]
        key = r3_key(base, a, j, field, f)
        if key in consumed and f != 'r3_skip_duplicate_check':
            # Same authenticated item: the unvaried no-write repeat path.
            return r3_consume(s, (base, a, j, 'valid'), args, None)
        if (l.applied if base == 'apply' else l.bit):
            # Lookup by key missed although the authenticated item was consumed:
            # a fresh record is opened and the effect applied again.
            t = s
            if base == 'apply':
                t = set_leg(s, a, j, l._replace(applications=l.applications + 1))
            return t._replace(r3=r3_bump(s.r3, args.legs, a, j, base, key))
        return r3_consume(s, (base, a, j, 'valid'), args, field)
    if kind == 'r3_cert':
        base, specimen = tag.split('|')
        roster_name = R3_CERT_ROSTER[base]
        roster = R3_CASES['certificates']['rosters'][roster_name]
        cert = R3_CASES['certificates']['specimen_data'][roster_name][specimen]
        # r3_admit is a pure function of (specimen, roster, fault): evaluated once per run.
        verdict = R3_ADMIT_CACHE.get(tag)
        if verdict is None:
            verdict = R3_ADMIT_CACHE[tag] = r3_admit(cert, roster, roster_name == 'consensus', f)
        if not verdict:
            return s
        return r3_step(s, (base, a, j, 'valid'), args)
    raise ValueError(kind)


# ===== r3 S9 expected side: reads the cases JSON; never calls r3_step/admin_step =====
def r3_expected(s, ev, args, spec):
    kind, a, j, tag = ev
    if not kind.startswith('r3_'):
        # admin_expected only reads effects/cycle/lost/replaced and returns its
        # prestate object unchanged on a no-op.
        prop, exp, stutter = admin_expected(s, ev, args, spec)
        if exp is s:
            return prop, s, stutter
        return r3_expected_base(s, ev, args, prop, exp, stutter)
    consumed, counts, snap, rolled, rb = s.r3
    if kind == 'r3_rollback':
        if snap is None or rolled:
            return 'r3_c4_once', s, False
        if snap[0] == 'block':
            ra, rj = snap[3]
            effects = list(s.effects)
            legs = list(effects[ra].legs)
            legs[rj] = snap[1]
            effects[ra] = effects[ra]._replace(legs=tuple(legs))
            index = (ra * args.legs + rj) * 2
            return 'r3_c4_once', R3State(tuple(effects), s.cycle, s.lost, s.replaced,
                                         (tuple(k for k in consumed if k != ('apply', ra, rj)),
                                          tuple(c - (1 if i == index else 0) for i, c in enumerate(counts)), None, True, (ra, rj))), False
        pre_base, pre_consumed, pre_counts, leg_id = snap
        return 'r3_c4_once', r3_with(pre_base, (pre_consumed, pre_counts, None, True, leg_id)), False
    if kind == 'r3_variant':
        base, field = tag.split('|')
        # An unauthenticated field has no authority: expect the unvaried outcome.
        prop, exp, stutter = r3_expected(s, (base, a, j, 'valid'), args, spec)
        return 'r3_c1_variant', exp, stutter
    if kind == 'r3_cert':
        base, specimen = tag.split('|')
        if R3_CASES['certificates']['specimens'][specimen]['expected'] != 'as_valid':
            return 'r3_c2_proof', s, False
        prop, exp, stutter = r3_expected(s, (base, a, j, 'valid'), args, spec)
        return 'r3_c2_proof', exp, stutter
    raise ValueError(kind)


def r3_expected_base(s, ev, args, prop, exp, stutter):
    kind, a, j, tag = ev
    consumed, counts, snap, rolled, rb = s.r3
    keys, cnt, snp, rld, rlg = consumed, counts, snap, rolled, rb
    if kind in R3_CASES['c1']['consumers'] and not kind.startswith('foreign'):
        l0 = s.effects[a].legs[j]
        l1 = exp.effects[a].legs[j]
        changed = (not l0.applied and l1.applied) if kind == 'apply' else (not l0.bit and l1.bit)
        if changed:
            index = (a * args.legs + j) * 2 + ['apply', 'ack'].index(kind)
            keys = tuple(sorted(set(keys) | {(kind, a, j)}, key=repr))
            cnt = tuple(c + (1 if i == index else 0) for i, c in enumerate(cnt))
            if kind == 'apply' and not rolled and (a, j) == (args.r3_rollback_actor, args.r3_rollback_leg):
                snp = (r3_base(s), consumed, counts, (a, j)) if args.r3_rollback_scope == 'chain' else ('block', l0, None, (a, j))
    if kind == 'final' and snp is not None and snp[3] == (a, j) and exp.effects[a].legs[j].final:
        snp = None   # Part A L10505: only non-canonical (non-final) history is replaced
    return prop, r3_with(exp, (keys, cnt, snp, rld, rlg)), stutter


def r3_state_checks(args, t):
    """Assertion side: recompute the consumption record from authenticated identity."""
    consumed, counts, snap, rolled, rb = t.r3
    legs = [(a, j, t.effects[a].legs[j]) for a in range(2) for j in range(args.legs)]
    single = all(c <= 1 for c in counts) and all(l.applications <= 1 for _, _, l in legs)
    authenticated = all(len(k) == 3 and k[0] in ('apply', 'ack') and k[1] in (0, 1) and 0 <= k[2] < args.legs
                        for k in consumed)
    once = single and all((('apply', a, j) in consumed) == l.applied and (('ack', a, j) in consumed) == l.bit
                          and (l.applied or not l.bit) for a, j, l in legs)
    return {'r3_c1_single_use': single, 'r3_c1_key_authenticated': authenticated, 'r3_c4_once': once}


def graph_r3(args, spec):
    """Retained graph exploration with the r3 alphabet and r3 assertions."""
    start = time.monotonic()
    root = r3_initial(args)
    states = [root]; index = {root: 0}; queue = collections.deque([0]); edges = []; parent = [None]; depth = [0]
    events = alphabet(args.legs, spec) + r3_alphabet(args)
    edge_count = 0; closed = collections.Counter(); max_expanded = 0; role_probes = 0
    sel = args.assertion
    want = lambda name: sel == 'all' or sel == name
    root_bad = [n for n, ok in r3_state_checks(args, root).items() if want(n) and not ok]
    if root_bad:
        return dict(status='COUNTEREXAMPLE', assertions=root_bad, trace=[], prestate=root, states=1, edges=0)

    def witness(i, ev, assertions, s, t, expected):
        trace = []; cursor = i
        while parent[cursor] is not None:
            prev, event = parent[cursor]; trace.append(event); cursor = prev
        return dict(status='COUNTEREXAMPLE', assertions=assertions, trace=list(reversed(trace)) + [ev],
                    prestate=s, actual=t, expected=expected, states=len(states), edges=edge_count,
                    frontier=len(queue) + 1, closed_state_depth=dict(closed), max_expanded_depth=max_expanded)
    while queue:
        if time.monotonic() - start >= args.seconds:
            return dict(status='INCOMPLETE', reason='time cap', states=len(states), frontier=len(queue), edges=edge_count)
        i = queue.popleft(); s = states[i]; targets = set(); max_expanded = max(max_expanded, depth[i])
        if all(e.closed or e.origin == 3 for e in s.effects):
            closed[depth[i]] += 1
        for ev in events:
            t = r3_step(s, ev, args)
            prop, expected, stutter = r3_expected(s, ev, args, spec)
            edge_count += 1
            if t is s and expected is s:
                targets.add(i)
                continue
            matches = t == expected or (stutter and t == s)
            bad = []
            if ev[0] == 'r3_variant':
                if want('r3_c1_variant') and not matches:
                    bad.append('r3_c1_variant')
            elif ev[0] == 'r3_cert':
                if want('r3_c2_proof') and not matches:
                    bad.append('r3_c2_proof')
                if want('r3_c2_state') and not (r3_base(t) == r3_base(expected) or (stutter and t == s)):
                    bad.append('r3_c2_state')
            elif ev[0] == 'r3_rollback':
                if want('r3_c4_once') and not matches:
                    bad.append('r3_c4_once')
            elif sel not in R3_ASSERTIONS and not matches:
                bad.append(prop)
            if t not in index:
                # State properties depend on the state only: each distinct
                # reachable state is checked once, when first discovered.
                for name, ok in r3_state_checks(args, t).items():
                    if want(name) and not ok and name not in bad:
                        bad.append(name)
            if bad:
                return witness(i, ev, bad, s, t, expected)
            if t not in index:
                if len(states) >= args.max_states:
                    return dict(status='INCOMPLETE', reason='state cap', states=len(states), frontier=len(queue) + 1, edges=edge_count)
                index[t] = len(states); states.append(t); depth.append(depth[i] + 1); parent.append((i, ev)); queue.append(index[t])
            targets.add(index[t])
        if sel not in R3_ASSERTIONS:
            for a, j, life, tag in itertools.product(range(2), range(args.legs), spec['metadata_lifecycle'], ('valid', 'wrongAccount', 'copiedOrigin', 'wrongDomain')):
                actual = role_can_use(s, a, j, life, tag, args.fault)
                expected = (s.effects[a].legs[j].role == 1 and spec['metadata_lifecycle'][life] and spec['admin_tag_expectations'][tag])
                role_probes += 1
                if actual != expected:
                    return witness(i, ('use', a, j, tag, life), ['role_use_binding'], s, actual, expected)
        edges.append(targets)
    result = dict(status='EXHAUSTED', states=len(states), edges=edge_count, frontier=0, max_discovered_depth=max(depth),
                  max_expanded_depth=max_expanded, closed_state_depth=dict(closed), role_use_probes=role_probes)
    if sel == 'all' or sel.startswith('progress_'):
        failures, inventory, blocked = progress(states, edges, args.legs, spec['role_after'][args.action])
        result.update(progress=inventory, blocked_by_missing_current_result=blocked)
        if failures:
            result.update(status='COUNTEREXAMPLE', assertions=sorted({x['assertion'] for x in failures}), counterexamples=failures[:2])
    # C-4 progress: from every post-rollback state with its effect canonical and
    # open, a state with the rolled-back leg applied again is reachable.
    reverse = [[] for _ in states]
    for i, targets in enumerate(edges):
        for k in targets:
            reverse[k].append(i)
    goal = {i for i, s in enumerate(states) if s.r3[3] and s.effects[s.r3[4][0]].legs[s.r3[4][1]].applied}
    seen = set(goal); q = collections.deque(goal)
    while q:
        for prev in reverse[q.popleft()]:
            if prev not in seen:
                seen.add(prev); q.append(prev)
    considered = [i for i, s in enumerate(states) if s.r3[3] and s.effects[s.r3[4][0]].origin == 2 and s.effects[s.r3[4][0]].opened]
    missing = [i for i in considered if i not in seen]
    result['r3'] = {'events': len(r3_alphabet(args)), 'rolled_back_states': sum(1 for s in states if s.r3[3]),
                    'c4_progress_considered': len(considered), 'c4_progress_missing': len(missing),
                    'reapplied_after_rollback_states': len(goal)}
    if want('r3_c4_progress') and (missing or not considered):
        prior = result.get('assertions', [])
        result.update(status='COUNTEREXAMPLE', assertions=sorted(set(prior) | {'r3_c4_progress'}),
                      r3_c4_witness=states[missing[0]] if missing else 'no post-rollback state reached')
    result['elapsed_seconds'] = time.monotonic() - start
    if time.monotonic() - start > args.seconds:
        result.update(status='INCOMPLETE', reason='time cap during progress check')
    return result


def r3_local_cases(args, spec):
    """C-2 at the local metadata consumer: the PA authority guard is driven by
    the specimen admission; expected disposition comes from the JSON label."""
    roster = R3_CASES['certificates']['rosters']['authority']
    data = R3_CASES['certificates']['specimen_data']['authority']
    cases = 0
    for op, row in spec['operations'].items():
        for specimen in sorted(data):
            guards = {x: True for x in spec['guards']}
            guards['authority'] = r3_admit(data[specimen], roster, False, args.fault)
            actual = local_step(op, 'OPEN', guards, {}, [], False, args.fault, spec)
            cases += 1
            if R3_CASES['certificates']['specimens'][specimen]['expected'] == 'as_valid':
                want_versions = [int(f in row['version_changed']) for f in spec['fields']]
                ok = actual['accepted'] and actual['fields'] == row['expected'] and actual['versions'] == want_versions
            else:
                ok = not actual['accepted'] and actual['fields'] == spec['old'] and actual['versions'] == [0] * 6
            if not ok:
                return dict(status='COUNTEREXAMPLE', assertions=['r3_c2_local'], case=dict(op=op, specimen=specimen), actual=actual, cases=cases)
    return dict(status='CHECKED_CASES', cases=cases)
# ===== end r3 S9 =====


def local_step(op,life,guards,domains,immutable,inner_failure,fault,spec):
    """Candidate decoded wrapper; input facts are not native implementations."""
    old=spec['old'];result=list(old);versions=[0]*6
    if op=='ESDTNFTUpdateAttributes':changed=[4];result[4]=spec['new'][4]
    elif op=='ESDTNFTAddURI':changed=[5];result[5]=old[5]+spec['new'][5]
    elif op in ('ESDTMetaDataUpdate','ESDTMetaDataRecreate'):
        changed=list(range(6));result=list(spec['new'])
    elif op=='ESDTMetaDataUpdate_empty':changed=[1];result[1]=spec['new'][1]
    elif op=='ESDTModifyCreator':changed=[1];result[1]=spec['new'][1]
    elif op=='ESDTModifyRoyalties':changed=[2];result[2]=spec['new'][2]
    elif op=='ESDTSetNewURIs':changed=[5];result[5]=spec['new'][5]
    else:raise ValueError(op)
    allow=True
    if life not in ('SETUP','OPEN') and fault!='local_skip_lifecycle':allow=False
    for key,value in guards.items():
        if not value and fault!='local_skip_'+key:allow=False
    for locus,d in domains.items():
        if d!='valid' and fault!='ignore_domain_'+locus:allow=False
    checked=[i for i in changed if not (fault=='ignore_implicit_creator' and i==1)]
    if any(spec['fields'][i] in immutable and result[i]!=old[i] for i in checked):allow=False
    if not allow:return dict(accepted=False,fields=old,versions=[0]*6,carrier=False,internal=True,principal='unchanged')
    for i in changed:versions[i]=1
    if fault=='drop_implicit_creator' and 1 in changed:result[1]=old[1]
    if inner_failure:
        result=old if fault!='partial_local_failure' else result;versions=[0]*6
    return dict(accepted=not inner_failure,fields=result,versions=versions,
                carrier=fault=='invent_local_envelope',internal=fault!='forge_manager_caller',
                principal='changed' if fault=='principal_change' else 'unchanged')


def local_cases(args,spec):
    cases=0
    valid_guards={x:True for x in spec['guards']};valid_domains={}
    inputs=[]
    for life in spec['metadata_lifecycle']:inputs.append((life,{}, {}, [],False))
    for key in spec['guards']:inputs.append(('OPEN',{key:False},{},[],False))
    # Hostile pairs are not discarded merely because a different guard denies.
    for x,y in itertools.combinations(spec['guards'],2):inputs.append(('OPEN',{x:False,y:False},{},[],False))
    for field in spec['fields']:inputs.append(('OPEN',{}, {},[field],False))
    inputs.append(('OPEN',{}, {},[],True))
    for op,row in spec['operations'].items():
        for life,changes,baddom,immutable,innerfail in inputs:
            guards=valid_guards|changes;domains=valid_domains|baddom
            actual=local_step(op,life,guards,domains,immutable,innerfail,args.fault,spec);cases+=1
            authorized=(spec['metadata_lifecycle'][life] and all(guards.values()) and all(spec['domain_cases'][x] for x in domains.values()) and not set(immutable)&set(row['changed']))
            errors=[]
            if actual['accepted']!=(authorized and not innerfail):errors.append('local_decision')
            if authorized and not innerfail:
                want_versions=[int(f in row['version_changed']) for f in spec['fields']]
                if actual['fields']!=row['expected'] or actual['versions']!=want_versions:errors.append('local_fields')
            if (not authorized or innerfail) and (actual['fields']!=spec['old'] or actual['versions']!=[0]*6):
                # Unauthorized writes are part of the decision assertion;
                # rollback of an otherwise authorized inner failure is distinct.
                name='local_atomic' if authorized and innerfail else 'local_decision'
                if name not in errors:errors.append(name)
            if actual['carrier']:errors.append('local_carrier')
            if not actual['internal']:errors.append('local_manager')
            if actual['principal']!='unchanged':errors.append('local_preservation')
            if errors:return dict(status='COUNTEREXAMPLE',assertions=errors,case=dict(op=op,life=life,guards=guards,domains=domains,immutable=immutable,inner_failure=innerfail),actual=actual,expected=row,cases=cases)
    # Separate role-manager decision: a target role is not a consumed role.
    for action,life,preheld in itertools.product(('grant','revoke'),spec['role_lifecycle'],(False,True)):
        expected=spec['role_lifecycle'][life][action]
        actual=(life=='SETUP' or life=='REQUALIFYING' or (life=='WIND_DOWN' and action=='revoke'))
        if args.fault=='grant_requires_preheld' and action=='grant':actual=actual and preheld
        cases+=1
        if actual!=expected:return dict(status='COUNTEREXAMPLE',assertions=['local_decision'],case=dict(action=action,life=life,target_preheld=preheld),actual=actual,expected=expected,cases=cases)
    for lookup,family,record in itertools.product(spec['record_expectations'],spec['families'],spec['record_kinds']):
        expected=spec['record_expectations'][lookup][family][spec['record_kinds'].index(record)]
        actual=(record!='absent') if lookup=='sender' else (family!='NonFungibleESDTv2' or record=='positive')
        if args.fault=='deny_dynamic_zero' and lookup=='helper' and family=='DynamicNFTESDT' and record=='zero':actual=False
        if args.fault=='synthesize_sender_record' and lookup=='sender' and record=='absent':actual=True
        cases+=1
        if actual!=expected:return dict(status='COUNTEREXAMPLE',assertions=['local_record'],case=dict(lookup=lookup,family=family,record=record),actual=actual,expected=expected,cases=cases)
    # Each purpose is a distinct verifier invocation, never an extra field or
    # a conjunction of every purpose on each metadata request.
    for locus,domain in itertools.product(spec['domain_consumers'],spec['domain_cases']):
        actual=(domain=='valid' or args.fault=='ignore_domain_'+locus)
        expected=spec['domain_cases'][domain];cases+=1
        if actual!=expected:return dict(status='COUNTEREXAMPLE',assertions=['domain_binding'],case=dict(consumer=locus,domain=domain),actual=actual,expected=expected,cases=cases)
    for row in spec['copy_merge']:
        preserve=row['current_version']>row['incoming_version']
        if args.fault=='equal_round_keeps_current':preserve=row['current_version']>=row['incoming_version']
        actual=row['current_value'] if preserve else row['incoming_value'];cases+=1
        if actual!=row['expected']:return dict(status='COUNTEREXAMPLE',assertions=['native_copy'],case=row,actual=actual,cases=cases)
    # Existing distributed copies are not rewritten by the inspected local writer.
    actual=[0]*3
    actual[0]=1
    if args.fault=='pretend_global_propagation':actual=[1]*3
    cases+=1
    if actual!=spec['distributed_first_reads']:return dict(status='COUNTEREXAMPLE',assertions=['native_copy'],case='local writer, two existing remote copies, before any transfer',actual=actual,expected=spec['distributed_first_reads'],cases=cases)
    return dict(status='CHECKED_CASES',cases=cases,assertions=['local_decision','local_fields','local_atomic','local_carrier','local_manager','local_preservation','local_record','native_copy','domain_binding'])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--spec',required=True);p.add_argument('--mode',choices=('admin','local','r3certs'),default='admin')
    p.add_argument('--legs',type=int,choices=(1,2,3),default=1);p.add_argument('--action',choices=('grant','revoke'),default='grant')
    p.add_argument('--foreign-actor',type=int,choices=(0,1),default=0);p.add_argument('--foreign-leg',type=int,default=0)
    p.add_argument('--fault',default='healthy');p.add_argument('--seconds',type=int,default=120);p.add_argument('--max-states',type=int,default=250000)
    p.add_argument('--smoke',action='store_true')
    p.add_argument('--r3',action='store_true');p.add_argument('--r3-cases');p.add_argument('--assertion',default='all')
    p.add_argument('--r3-rollback-actor',type=int,choices=(0,1));p.add_argument('--r3-rollback-leg',type=int)
    p.add_argument('--r3-rollback-scope',choices=('chain','block'),default='chain')
    args=p.parse_args()
    if args.r3_rollback_actor is None:args.r3_rollback_actor=args.foreign_actor
    if args.r3_rollback_leg is None:args.r3_rollback_leg=args.foreign_leg
    if not 0<=args.r3_rollback_leg<args.legs:p.error('rollback leg outside graph')
    if (args.r3 or args.mode=='r3certs') and not args.r3_cases:p.error('--r3-cases required')
    if args.assertion!='all' and not args.r3:p.error('--assertion selects r3 assertions only')
    if args.r3_cases:R3_CASES.update(r3_load_cases(args.r3_cases))
    if not (0<=args.foreign_leg<args.legs):p.error('foreign leg outside graph')
    if not (0<args.max_states<=250000 and 0<args.seconds<=(900 if args.legs==3 and args.fault=='healthy' and args.mode=='admin' else 120)):p.error('owner caps exceeded')
    progress_faults={f'stall_source_{a}' for a in range(2)}|{f'stall_close_{a}' for a in range(2)}|{f'stall_leg_{a}_{j}' for a in range(2) for j in range(args.legs)}
    if args.fault not in set(SAFETY)|progress_faults|{'healthy'}|set(R3_C1_FAULTS)|set(R3_C2_FAULTS)|set(R3_C4_FAULTS):p.error('unknown fault')
    if args.assertion not in ('all',)+R3_ASSERTIONS and not args.assertion.startswith('progress_'):p.error('unknown assertion')
    spec=json.loads(Path(args.spec).read_text())
    if args.smoke:
        s=initial(args.legs,args.action);ev=('admit',0,0,'valid');t=admin_step(s,ev,args)
        prop,want,_=admin_expected(s,ev,args,spec);assert t==want and prop=='admin_admit'
        result=dict(status='SMOKE',source_transition=True,hostile_alphabet=len(alphabet(args.legs,spec)))
    elif args.mode=='r3certs':result=r3_certificate_table(R3_CASES,args.fault)
    else:result=local_cases(args,spec) if args.mode=='local' else graph(args,spec)
    if args.r3 and args.mode=='local' and result['status']=='CHECKED_CASES':
        extra=r3_local_cases(args,spec)
        if extra['status']!='CHECKED_CASES':result=extra
        else:result['r3_local_cases']=extra['cases']
    result.update(arguments=vars(args),checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),spec_sha256=hashlib.sha256(Path(args.spec).read_bytes()).hexdigest(),graph_families=spec['graph_families'] if args.mode=='admin' else 'Decoded local predicates and native record/field observations; no admitted production family.',graph_routes=spec['graph_routes'],bounds=spec['bounds'])
    if args.r3_cases:result['r3_cases_sha256']=hashlib.sha256(Path(args.r3_cases).read_bytes()).hexdigest()
    print(json.dumps(result,sort_keys=True))
    if result['status']=='INCOMPLETE':return 2
    if result['status']=='COUNTEREXAMPLE':return 1  # r3 correction: retained exited 0
    return 0


if __name__=='__main__':sys.exit(main())
