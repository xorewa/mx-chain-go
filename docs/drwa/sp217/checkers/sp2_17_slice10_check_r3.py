#!/usr/bin/env python3
"""S10 revision 2 decoded finite contracts. Standard library, offline, no native execution.

EXPECTATIONS.json is mandatory and authored before this checker. Candidate and
oracle deliberately share no custom guard or update helper. State ordinals and
bitmaps are experimental projections, never production keys, codecs or defaults.

r3 (7 Dec 2026): byte copy of the retained checker
qualification/tools/sec05/sp2_17_slice10_check_r2.py (SHA-256
f74010b78ed5afa460bd95dc2ad14fb6985c89fe7b8b660f92f08b66c07a08a4) extended with
executable defensive cases C-1, C-2, C-4 and the closure_plan substitution case
from evidence/f_lanes/SP2-17_HOSTILE_ADEQUACY_REVIEW.md. Without --r3 the
retained relation, alphabet and outputs are unchanged. With --r3 --r3-cases PATH
the graph adds unauthenticated-field variants (C-1), certificate/proof
specimens (C-2), one block replacement after a selected consumption (C-4,
--r3-rollback) and closure_plan substitution in the direction selected by
--r3-genesis-plan; --mode r3certs runs the bounded proof-admission table.
Expected r3 outcomes come from the cases JSON and the retained expected(),
never from candidate() or r3_step().
"""
import argparse
import collections
import dataclasses
import hashlib
import itertools
import json
from pathlib import Path
import time
from typing import NamedTuple


@dataclasses.dataclass(frozen=True)
class State:
    phase: str = 'idle'
    closure: int = 0
    quiet: int = 0
    target_final: bool = False
    owner: bool = False
    step: int = 0
    mutations: int = 0
    exported: bool = False
    applied: bool = False
    irreversible: bool = False
    prepared: int = 0
    local: int = 0
    current_ack: int = 0
    current: str = 'old'
    outcome: str = 'none'
    entitlement: bool = False
    converged: int = 0
    recovered: bool = False
    ready: int = 0
    sealed: int = 0
    setup_quiet: int = 0
    source: str = 'OPEN'


def candidate(s, event, cfg, fault):
    """Candidate executable contract. No oracle/specification interpreter calls."""
    op, actor, leg, tag = event
    n, plan = cfg['legs'], cfg['plan']
    all_shards, all_loci = (1 << n) - 1, (1 << (n + 1)) - 1
    bit = 1 << leg
    good = tag == 'valid'
    if fault == 'binding_' + op and tag == 'foreignA':
        good = True
    if not good:
        return s
    normal = cfg['plane'] == 'NORMAL'
    forward = s.irreversible or s.current != 'old'
    if op == 'start' and s.phase == 'idle' and (normal or fault == 'new_start_failsafe'):
        return dataclasses.replace(s, phase='closing', owner=True)
    if op == 'closure' and s.phase == 'closing' and leg < n:
        return dataclasses.replace(s, closure=s.closure | bit)
    if op == 'quiescence' and s.phase == 'closing' and (s.closure == all_shards or fault == 'drain_before_closure'):
        return dataclasses.replace(s, quiet=s.quiet | bit)
    if op == 'prepare' and s.phase == 'closing' and s.closure == all_shards and s.quiet == all_loci:
        return dataclasses.replace(s, phase='target')
    if op == 'finalize_target' and s.phase == 'target':
        return dataclasses.replace(s, phase='admin', target_final=True)
    if op == 'emit' and s.phase in ('target', 'admin') and (s.target_final or fault == 'emit_nonfinal') and not s.exported and s.step < plan and leg == s.step:
        if not normal and not cfg['remaining_permitted']:
            if fault == 'suppress_unspecified_export':
                return s
            if fault == 'unspecified_export_mutates_accounting':
                return dataclasses.replace(s, exported=True, mutations=s.mutations+1)
        return dataclasses.replace(s, exported=True)
    if op == 'apply' and s.phase == 'admin' and s.exported and (not s.applied or fault == 'duplicate_native_mutation') and leg == s.step and (normal or (forward and cfg['remaining_permitted']) or fault == 'apply_forbidden_failsafe'):
        return dataclasses.replace(s, applied=True, irreversible=True, mutations=s.mutations+1)
    if op == 'admin_ack' and s.phase == 'admin' and s.exported and s.applied and leg == s.step:
        return dataclasses.replace(s, step=s.step+1, exported=False, applied=False)
    if op == 'admin_quiescence' and s.phase == 'admin' and s.step == plan and not s.exported:
        return dataclasses.replace(s, phase='preparing')
    if op == 'prepared_ack' and s.phase == 'preparing' and leg < n:
        return dataclasses.replace(s, prepared=s.prepared | bit)
    if op == 'currentize' and s.phase == 'preparing' and (s.prepared == all_shards or fault == 'current_before_all_prepared'):
        return dataclasses.replace(s, phase='current', current='target')
    if op == 'local_current' and s.phase == 'current' and leg < n:
        return dataclasses.replace(s, local=s.local | bit)
    if op == 'current_ack' and s.phase == 'current' and leg < n and s.local & bit:
        if fault == f'freeze_{actor}_{leg}':
            return s
        return dataclasses.replace(s, current_ack=s.current_ack | bit)
    if op == 'complete' and s.phase == 'current' and s.current_ack == all_shards:
        return dataclasses.replace(s, phase='done', owner=False, outcome='completed', entitlement=True)
    if op == 'fence_permission' and s.phase == 'admin' and s.exported and not s.applied and not forward and normal:
        # This denotes supplied canonical non-consumption/invalidation evidence,
        # not unilateral deletion of a live permission or a timeout.
        return dataclasses.replace(s, exported=False)
    if op == 'cancel' and s.phase in ('closing', 'target', 'admin', 'preparing', 'current') and normal and (not s.exported or fault == 'cancel_inflight') and (not s.irreversible or fault == 'cancel_after_admin') and (s.current == 'old' or fault == 'cancel_after_pointer'):
        return State(phase='cancelled', source=s.source, outcome='cancelled', entitlement=True,
                     current=s.current if fault == 'cancel_after_pointer' else 'old')
    if op == 'continuation_ack' and s.phase == 'cancelled' and not s.recovered:
        return dataclasses.replace(s, converged=s.converged | bit)
    if op == 'recover' and s.phase in ('done', 'cancelled') and not s.recovered and s.entitlement:
        return dataclasses.replace(s, recovered=True, current='successor', converged=0)
    if op == 'recovery_ack' and s.phase in ('done', 'cancelled') and s.recovered:
        return dataclasses.replace(s, converged=s.converged | bit)
    if op == 'resume' and s.phase in ('done', 'cancelled') and s.entitlement and normal and (not cfg['token_head'] or s.source != 'OPEN') and ((s.phase == 'done' and not s.recovered) or s.converged == all_loci):
        return dataclasses.replace(s, phase='opened' if s.source == 'OPEN' else 'setup', entitlement=False, ready=0, sealed=0)
    if op == 'setup_ready' and s.phase == 'setup' and leg < n:
        return dataclasses.replace(s, ready=s.ready | bit)
    if op == 'seal' and s.phase == 'setup' and s.ready == all_shards:
        return dataclasses.replace(s, phase='sealed')
    if op == 'seal_ack' and s.phase == 'sealed' and leg < n:
        return dataclasses.replace(s, sealed=s.sealed | bit)
    if op == 'setup_quiescence' and s.phase == 'sealed':
        if fault == f'freeze_setup_{actor}_{leg}':
            return s
        return dataclasses.replace(s, setup_quiet=s.setup_quiet | bit)
    if op == 'open_setup' and s.phase == 'sealed' and s.sealed == all_shards and (s.setup_quiet == all_loci or fault == 'skip_fresh_setup_quiescence') and normal and not cfg['token_head']:
        return dataclasses.replace(s, phase='opened')
    if op == 'retire' and s.phase in ('done', 'cancelled') and s.entitlement and normal and (s.outcome == 'completed' or fault == 'launder_cancel' or (fault == 'launder_recovered_cancel' and s.recovered)) and (not s.recovered or s.converged == all_loci):
        return dataclasses.replace(s, phase='retirement', entitlement=False, owner=True)
    # setup_effect/economic are observations, with separate decision postconditions.
    # ordinary_successor, expire and restart preserve this entire projected state.
    if fault == 'semantic_' + op:
        # A faulty denial path that drops its owning source context is a real
        # state mutation, rather than a setup/compile failure.
        return dataclasses.replace(s, source='LOST')
    return s


def expected(s, event, cfg):
    """Independent postcondition relation, derived from the prewritten source table.

    Use a plain field dictionary, no candidate helper, dataclasses.replace,
    candidate guard, or candidate result as an input to the oracle.
    """
    op, actor, leg, tag = event
    d = dict(vars(s))
    if tag != 'valid':
        return d
    n = cfg['legs']
    required = sum(2**i for i in range(n))
    loci = sum(2**i for i in range(n+1))
    b = 2**leg
    changes = {}
    if op == 'start':
        if s.phase == 'idle' and cfg['plane'] == 'NORMAL': changes = {'phase':'closing','owner':True}
    elif op == 'closure':
        if s.phase == 'closing' and leg != n: changes = {'closure':s.closure | b}
    elif op == 'quiescence':
        if s.phase == 'closing' and s.closure == required: changes = {'quiet':s.quiet | b}
    elif op == 'prepare':
        if s.phase == 'closing' and s.quiet == loci and s.closure == required: changes = {'phase':'target'}
    elif op == 'finalize_target':
        if s.phase == 'target': changes = {'phase':'admin','target_final':True}
    elif op == 'emit':
        if s.phase == 'admin' and s.target_final and s.step < cfg['plan'] and s.step == leg and not s.exported:
            if cfg['plane']=='FAIL_SAFE' and not cfg['remaining_permitted']:
                # Owner ruling: source does not specify this new export value.
                # Omit just that expected field, retaining every other check.
                d.pop('exported')
            else:
                changes = {'exported':True}
    elif op == 'apply':
        allowed_plane = cfg['plane'] == 'NORMAL' or ((s.irreversible or s.current in ('target','successor')) and cfg['remaining_permitted'])
        if s.phase == 'admin' and s.exported and s.applied is False and s.step == leg and allowed_plane: changes = {'applied':True,'irreversible':True,'mutations':s.mutations+1}
    elif op == 'admin_ack':
        if s.phase == 'admin' and s.applied and s.exported and leg == s.step: changes = {'step':s.step+1,'exported':False,'applied':False}
    elif op == 'admin_quiescence':
        if s.phase == 'admin' and not s.exported and s.step == cfg['plan']: changes = {'phase':'preparing'}
    elif op == 'prepared_ack':
        if s.phase == 'preparing' and leg != n: changes = {'prepared':s.prepared | b}
    elif op == 'currentize':
        if s.phase == 'preparing' and s.prepared == required: changes = {'phase':'current','current':'target'}
    elif op == 'local_current':
        if s.phase == 'current' and leg != n: changes = {'local':s.local | b}
    elif op == 'current_ack':
        if s.phase == 'current' and leg != n and s.local & b: changes = {'current_ack':s.current_ack | b}
    elif op == 'complete':
        if s.phase == 'current' and s.current_ack == required: changes = {'phase':'done','owner':False,'outcome':'completed','entitlement':True}
    elif op == 'fence_permission':
        if s.phase == 'admin' and s.exported and not s.applied and s.current == 'old' and not s.irreversible and cfg['plane'] == 'NORMAL': changes = {'exported':False}
    elif op == 'cancel':
        if s.phase in ['closing','target','admin','preparing','current'] and s.current == 'old' and not s.irreversible and not s.exported and cfg['plane'] == 'NORMAL':
            # Exact generation replacement: earlier ACK bits cannot count toward
            # cancellation convergence. Immutable historical evidence is external.
            changes = {'phase':'cancelled','closure':0,'quiet':0,'target_final':False,'owner':False,'step':0,'mutations':0,'exported':False,'applied':False,'irreversible':False,'prepared':0,'local':0,'current_ack':0,'current':'old','outcome':'cancelled','entitlement':True,'converged':0,'recovered':False,'ready':0,'sealed':0,'setup_quiet':0}
    elif op == 'continuation_ack':
        if s.phase == 'cancelled' and not s.recovered: changes = {'converged':s.converged | b}
    elif op == 'recover':
        if s.phase in ['cancelled','done'] and not s.recovered and s.entitlement: changes = {'recovered':True,'current':'successor','converged':0}
    elif op == 'recovery_ack':
        if s.phase in ['cancelled','done'] and s.recovered: changes = {'converged':s.converged | b}
    elif op == 'resume':
        convergence = s.phase == 'done' and not s.recovered or s.converged == loci
        restriction = cfg['token_head'] and s.source == 'OPEN'
        if s.phase in ['done','cancelled'] and s.entitlement and convergence and cfg['plane'] == 'NORMAL' and not restriction: changes = {'phase':{'OPEN':'opened','SETUP':'setup','SETUP_SEALED':'setup'}[s.source],'entitlement':False,'ready':0,'sealed':0}
    elif op == 'setup_ready':
        if s.phase == 'setup' and leg != n: changes = {'ready':s.ready | b}
    elif op == 'seal':
        if s.phase == 'setup' and s.ready == required: changes = {'phase':'sealed'}
    elif op == 'seal_ack':
        if s.phase == 'sealed' and leg != n: changes = {'sealed':s.sealed | b}
    elif op == 'setup_quiescence':
        if s.phase == 'sealed': changes = {'setup_quiet':s.setup_quiet | b}
    elif op == 'open_setup':
        if s.phase == 'sealed' and s.sealed == required and s.setup_quiet == loci and cfg['plane'] == 'NORMAL' and not cfg['token_head']: changes = {'phase':'opened'}
    elif op == 'retire':
        if s.phase == 'done' and s.outcome == 'completed' and s.entitlement and cfg['plane'] == 'NORMAL' and (not s.recovered or s.converged == loci): changes = {'phase':'retirement','entitlement':False,'owner':True}
    d.update(changes)
    return d


def observation(s, op, leg, cfg, fault):
    if op == 'economic':
        value = s.phase == 'opened'
        if fault == 'economic_while_closed': value = True
        return value
    if op == 'setup_effect':
        value = s.phase == 'setup' and leg < cfg['legs'] and bool(s.ready & (1 << leg))
        if fault == 'reuse_setup_seal': value = s.source == 'SETUP_SEALED'
        return value
    return None



def progress_checks(states, reverse, args, cfg, enabled):
    """Source-defined local milestones, separate from whole-action progress.

    Shared prerequisites delimit relevance; a local goal never requires another
    leg's ACK. No candidate/expected/observation helper is called here.
    """
    inventory=[];failures=[]
    imposed=(args.blocked and args.plane=='FAIL_SAFE' and cfg['plan']>1) or args.token_head
    for actor in (0,1):
        def assess(name, components):
            active=not args.only or name in enabled
            details=[];first=None
            for component,relevant,target in components:
                goals={i for i,state in enumerate(states) if target(state)}
                reached=set(goals);work=collections.deque(goals)
                while work:
                    for prev in reverse[actor].get(work.popleft(),()):
                        if prev not in reached:reached.add(prev);work.append(prev)
                considered=[i for i,state in enumerate(states) if relevant(state)]
                missing=[i for i in considered if i not in reached]
                details.append(dict(component=component,considered=len(considered),goals=len(goals),unreachable=len(missing)))
                if missing and first is None:first=(component,missing[0])
            status='not_enabled' if not active else 'imposed_blocker_no_progress_claim' if imposed else 'counterexample' if first else 'satisfied'
            inventory.append(dict(assertion=name,status=status,components=details))
            if active and first and not imposed:
                component,i=first;failures.append(dict(assertion=name,component=component,before=vars(states[i]),sid=i,reason='no productive path to this source-defined goal'))
        # The former full opening/completion guarantee is retained, not weakened.
        assess(f'progress_action_{actor}',[('whole_action',lambda state:True,
            lambda state:state.phase in (('opened','retirement') if cfg['plane']=='NORMAL' else ('done','retirement')))])
        for leg in range(args.legs):
            bit=2**leg;required=(2**args.legs)-1
            assess(f'progress_{actor}_{leg}',[
                ('closure',lambda state:state.phase=='closing',lambda state:bool(state.closure & bit)),
                ('drain',lambda state:state.phase=='closing' and state.closure==required,lambda state:bool(state.quiet & bit)),
                ('own_plan_step',lambda state:state.phase=='admin' and state.step==leg and leg<cfg['plan'],lambda state:state.step>leg),
                ('prepared',lambda state:state.phase=='preparing',lambda state:bool(state.prepared & bit)),
                ('current',lambda state:state.phase=='current',lambda state:bool(state.current_ack & bit)),
                ('continuation',lambda state:state.phase=='cancelled' or (state.phase=='done' and state.recovered),lambda state:bool(state.converged & bit)),
                ('setup_ready',lambda state:state.phase=='setup',lambda state:bool(state.ready & bit)),
                ('setup_seal_and_quiescence',lambda state:state.phase=='sealed',lambda state:bool(state.sealed & bit) and bool(state.setup_quiet & bit)),
            ])
        meta=2**args.legs
        assess(f'progress_setup_meta_{actor}',[('metachain_setup_quiescence',lambda state:state.phase=='sealed',lambda state:bool(state.setup_quiet & meta))])
    return inventory,failures


def explore(args, spec):
    if getattr(args, 'r3', False):
        return explore_r3(args, spec)
    cfg = dict(legs=args.legs, plan=0 if args.empty else args.legs, plane=args.plane,
               remaining_permitted=not args.blocked, token_head=args.token_head)
    root = State(source=args.source)
    # Independent source-described forward-only seed, not candidate-generated.
    if args.plane == 'FAIL_SAFE':
        if cfg['plan']:
            root = State(phase='admin', closure=(1<<args.legs)-1, quiet=(1<<(args.legs+1))-1,
                         owner=True, target_final=True, step=1, mutations=1, irreversible=True, source=args.source)
        else:
            root = State(phase='current', closure=(1<<args.legs)-1, quiet=(1<<(args.legs+1))-1,
                         owner=True, target_final=True, prepared=(1<<args.legs)-1, current='target', source=args.source)
    states=[root]; ids={root:0}; depths=[0]; parent={}; queue=collections.deque([0])
    reverse=[collections.defaultdict(set),collections.defaultdict(set)]
    expanded=0; edges=0; closed=collections.Counter(); max_expanded=0
    unspecified_exports=[];unspecified_export_attempts=0
    ops=list(spec['operations'])
    tags=list(spec['hostile_tags'])
    # Independent of state and every transition guard. Foreign cycles occur on
    # one selected leg; every other hostile tag is offered on every locus.
    alphabet=[(op,a,l,t) for op in ops for a in (0,1) for l in range(args.legs+1)
              for t in tags if t not in ('foreignA','foreignB') or l == args.foreign_leg]
    start=time.monotonic(); violation=None; cut=False
    enabled=set(args.only.split(',')) if args.only else set(ops)
    while queue:
        if time.monotonic()-start >= args.seconds:
            cut=True; break
        sid=queue.popleft();s=states[sid]; depth=depths[sid]
        if s.phase in ('done','cancelled','opened','retirement'):closed[depth]+=1
        for event in alphabet:
            op,a,l,t=event; edges+=1
            actual=candidate(s,event,cfg,args.fault)
            if op=='emit' and cfg['plane']=='FAIL_SAFE' and not cfg['remaining_permitted']:
                if tag_is_valid := (t=='valid' and s.phase=='admin' and s.target_final and not s.exported and s.step<cfg['plan'] and l==s.step):
                    unspecified_export_attempts+=1
                if not s.exported and actual.exported:
                    unspecified_exports.append(dict(flag='export of a FAIL_SAFE-forbidden step — Part A unspecified',before=vars(s),event=event,actual=vars(actual),expected_export=None))
            if op in enabled:
                want=expected(s,event,cfg)
                if {key:vars(actual)[key] for key in want}!=want:
                    violation={'assertion':op,'before':vars(s),'event':event,'actual':vars(actual),'expected':want,'sid':sid};break
                obs=observation(s,op,l,cfg,args.fault)
                if op in ('economic','setup_effect'):
                    wanted=(s.phase=='opened') if op=='economic' else (s.phase=='setup' and l!=args.legs and (s.ready//(2**l))%2==1)
                    # Hostile requests never obtain a positive observation.
                    actual_obs=obs if t=='valid' else False
                    expected_obs=wanted if t=='valid' else False
                    if actual_obs!=expected_obs:
                        violation={'assertion':op,'before':vars(s),'event':event,'actual_observation':actual_obs,'expected_observation':expected_obs,'sid':sid};break
            if actual not in ids:
                if len(states)>=args.states:
                    cut=True;break
                ids[actual]=len(states);states.append(actual);depths.append(depth+1);parent[ids[actual]]=(sid,event);queue.append(ids[actual])
            tid=ids[actual]
            # Future cancellation/recovery/retirement cannot substitute for
            # productive progress of an extant admitted branch.
            if t=='valid' and op not in ('cancel','fence_permission','recover','retire'):
                reverse[a][tid].add(sid)
        if violation or cut: break
        expanded+=1
        max_expanded=max(max_expanded,depth)
    properties=[];progress_failures=[]
    if not violation and not cut:
        properties,progress_failures=progress_checks(states,reverse,args,cfg,enabled)
        if progress_failures:violation=dict(progress_failures[0])
    trace=[]
    if violation:
        i=violation.pop('sid')
        while i:
            p,event=parent[i];trace.append(event);i=p
        trace.reverse()
        if 'event' in violation:trace.append(violation['event'])
    blocked=(args.blocked and args.plane=='FAIL_SAFE' and cfg['plan']>1) or args.token_head
    return dict(status='COUNTEREXAMPLE' if violation else 'INCOMPLETE' if cut else 'EXHAUSTED_BLOCKED' if blocked else 'EXHAUSTED',
                states=len(states),edges=edges,expanded=expanded,frontier=len(queue)+(1 if cut else 0),
                discovered_depth=max(depths),fully_expanded_max_depth=max_expanded,
                closed_state_depth=dict(sorted(closed.items())),seconds=time.monotonic()-start,
                violation=violation,trace=trace,assertions=sorted(enabled),progress=properties,
                progress_failures=progress_failures,unspecified_exports=unspecified_exports,
                unspecified_export_attempts=unspecified_export_attempts,expected_forbidden_export=None,
                blocker=('Imposed token head blocks opening/OPEN continuation; setup return retains its own permitted mapping. No global holder census or lift is fabricated.' if args.token_head else 'Remaining step is forbidden by an imposed restriction; no restoration/NORMAL dependency is modelled, so no cycle or progress proof.') if blocked else None,
                configuration=cfg,alphabet=len(alphabet),families='Already admitted plan contract only; creator first consumer and F05/F07 are separate tables, not all-family native integration.',
                routes='Abstract metachain owner, configured execution loci, canonical target/ACK evidence, one lawful successor and atomic snapshots. No native transport, relay, fee, partial persistence, finality or cryptography.')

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


# ===== r3 S10 defensive extension: C-1, C-2, C-4, closure_plan (transition side) =====
R3_CASES = {}
R3_C1_FAULTS = ('r3_key_from_unbound', 'r3_skip_duplicate_check')
R3_C4_FAULTS = ('r3_rollback_keeps_key', 'r3_rollback_keeps_effect')
R3_PLAN_FAULTS = tuple(f'r3_plan_{k}_{d}' for k in ('skip_start', 'skip_prepare', 'skip_both', 'block_unchanged') for d in ('b2p', 'p2b'))
R3_ASSERTIONS = ('r3_c1_variant', 'r3_c1_single_use', 'r3_c1_key_authenticated', 'r3_c2_proof', 'r3_c2_state',
                 'r3_c4_once', 'r3_c4_progress', 'r3_plan_refusal', 'r3_plan_control', 'r3_inv23')
R3_CONSUMERS = ('apply', 'admin_ack', 'current_ack', 'resume')
R3_CERT_ROSTER = {'start': 'authority', 'cancel': 'authority', 'recover': 'authority', 'resume': 'authority',
                  'finalize_target': 'consensus', 'admin_ack': 'consensus', 'current_ack': 'consensus'}
R3_OTHER_PLAN = {'burn-and-retire': 'preserve-and-close', 'preserve-and-close': 'burn-and-retire'}


class R3Node(NamedTuple):
    base: object
    r3: tuple   # (consumed keys, counts, (current plan, target plan), snapshot, rolled consumer)


def r3_slot(kind, k, n):
    return {'apply': k, 'admin_ack': n + k, 'current_ack': 2 * n + k, 'resume': 3 * n}[kind]


def r3_consumed_now(kind, k, s):
    """Transition-side: has the authenticated item already been consumed?"""
    if kind == 'apply':
        return s.step > k or (s.step == k and s.applied)
    if kind == 'admin_ack':
        return s.step > k
    if kind == 'current_ack':
        return bool(s.current_ack & (1 << k))
    return s.phase in ('opened', 'setup', 'sealed')


def r3_key(kind, k, field, fault):
    key = (kind, k)
    if fault == 'r3_key_from_unbound':
        key = key + (field,)
    return key


def r3_union(keys, key):
    return tuple(sorted(set(keys) | {key}, key=repr))


def r3_bump(counts, slot):
    return counts[:slot] + (counts[slot] + 1,) + counts[slot + 1:]


def r3_plan_fault(fault, kind, current):
    d = 'b2p' if current == 'burn-and-retire' else 'p2b'
    return fault in (f'r3_plan_{kind}_{d}', f'r3_plan_skip_both_{d}')


def r3_root(root, cfg, args):
    n = cfg['legs']
    keys = []
    counts = [0] * (3 * n + 1)
    domain = [('apply', k) for k in range(cfg['plan'])] + [('admin_ack', k) for k in range(cfg['plan'])] + \
             [('current_ack', k) for k in range(n)] + [('resume', 0)]
    for kind, k in domain:
        if r3_consumed_now(kind, k, root):
            keys.append((kind, k))
            counts[r3_slot(kind, k, n)] = 1
    target = args.r3_genesis_plan if root.phase != 'idle' else None
    return R3Node(root, (tuple(sorted(keys, key=repr)), tuple(counts), (args.r3_genesis_plan, target), None, None))


def r3_alphabet(args, cfg):
    ev = []
    n = cfg['legs']
    for a in (0, 1):
        for kind in R3_CONSUMERS:
            ks = range(cfg['plan']) if kind in ('apply', 'admin_ack') else range(n) if kind == 'current_ack' else (0,)
            for k in ks:
                for field in R3_CASES['c1']['consumers'][kind]['unbound_fields']:
                    ev.append(('r3_variant', a, k, kind + '|' + field))
        for op, roster in R3_CERT_ROSTER.items():
            ks = range(cfg['plan']) if op == 'admin_ack' else range(n) if op == 'current_ack' else (0,)
            for k in ks:
                for specimen in sorted(R3_CASES['certificates']['specimen_data'][roster]):
                    ev.append(('r3_cert', a, k, op + '|' + specimen))
        for tag in ('start|substitute', 'start|unchanged', 'prepare|substitute', 'prepare|unchanged'):
            ev.append(('r3_plan', a, 0, tag))
    ev.append(('r3_rollback', 0, 0, 'valid'))
    return ev


def r3_base_step(node, ev, cfg, args, field):
    """Retained candidate() plus durable records, plan binding and snapshot."""
    s = node.base
    op, a, leg, tag = ev
    f = args.fault
    consumed, counts, plans, snap, rolled = node.r3
    current, target = plans
    n = cfg['legs']
    if tag == 'valid':
        if op == 'prepare' and target is not None and target != current and not r3_plan_fault(f, 'skip_prepare', current):
            return node   # preparation revalidates the bound target closure plan
        if op in R3_CONSUMERS:
            k = 0 if op == 'resume' else leg
            if r3_key(op, k, field, f) in consumed and not r3_consumed_now(op, k, s):
                return node   # the durable consumption record refuses
    t = candidate(s, ev, cfg, f)
    if t is s:
        return node
    if tag == 'valid':
        hit = None
        if op == 'apply' and not s.applied and t.applied:
            hit = ('apply', s.step)
        elif op == 'admin_ack' and t.step > s.step:
            hit = ('admin_ack', s.step)
        elif op == 'current_ack' and (t.current_ack & ~s.current_ack):
            hit = ('current_ack', leg)
        elif op == 'resume' and s.phase in ('done', 'cancelled') and t.phase in ('opened', 'setup'):
            hit = ('resume', 0)
        if hit is not None:
            pre = (s, consumed, counts, plans)
            consumed = r3_union(consumed, r3_key(hit[0], hit[1], field, f))
            counts = r3_bump(counts, r3_slot(hit[0], hit[1], n))
            if rolled is None and hit[0] == args.r3_rollback:
                snap = pre + (hit,)
            if snap is not None and args.r3_rollback == 'apply' and hit[0] == 'admin_ack' and hit[1] == snap[4][1]:
                snap = None   # canonical ACK of the step: its application is final
        if op == 'start' and s.phase == 'idle' and t.phase == 'closing':
            target = current
        if op == 'currentize' and t.current == 'target' and s.current != 'target' and target is not None:
            current = target
        if op == 'cancel' and t.phase == 'cancelled' and s.phase != 'cancelled':
            target = None
    return R3Node(t, (consumed, counts, (current, target), snap, rolled))


def r3_step(node, ev, cfg, args):
    op, a, leg, tag = ev
    f = args.fault
    s = node.base
    consumed, counts, plans, snap, rolled = node.r3
    n = cfg['legs']
    if op == 'r3_rollback':
        if snap is None or rolled is not None:
            return node
        pre_s, pre_consumed, pre_counts, pre_plans, hit = snap
        keys = consumed if f == 'r3_rollback_keeps_key' else pre_consumed
        base = s if f == 'r3_rollback_keeps_effect' else pre_s
        return R3Node(base, (keys, pre_counts, pre_plans, None, hit))
    if op == 'r3_variant':
        kind, field = tag.split('|')
        key = r3_key(kind, leg, field, f)
        if key in consumed and f != 'r3_skip_duplicate_check':
            return node
        if r3_consumed_now(kind, leg, s):
            # Lookup by key missed although consumed: a fresh record, applied again.
            t = s
            if kind == 'apply':
                t = dataclasses.replace(s, mutations=s.mutations + 1)
            elif kind == 'admin_ack':
                t = dataclasses.replace(s, step=s.step + 1)
            return R3Node(t, (r3_union(consumed, key), r3_bump(counts, r3_slot(kind, leg, n)), plans, snap, rolled))
        return r3_base_step(node, (kind, a, leg, 'valid'), cfg, args, field)
    if op == 'r3_cert':
        kind, specimen = tag.split('|')
        roster_name = R3_CERT_ROSTER[kind]
        roster = R3_CASES['certificates']['rosters'][roster_name]
        cert = R3_CASES['certificates']['specimen_data'][roster_name][specimen]
        if not r3_admit(cert, roster, roster_name == 'consensus', f):
            return node
        return r3_base_step(node, (kind, a, leg, 'valid'), cfg, args, None)
    if op == 'r3_plan':
        kind, mode = tag.split('|')
        current, target = plans
        d = 'b2p' if current == 'burn-and-retire' else 'p2b'
        if mode == 'unchanged':
            if f == f'r3_plan_block_unchanged_{d}':
                return node
            return r3_base_step(node, (kind, a, 0, 'valid'), cfg, args, None)
        other = R3_OTHER_PLAN[current]
        if kind == 'start':
            if not r3_plan_fault(f, 'skip_start', current):
                return node   # proposal/start rejects a changed immutable closure plan
            t = candidate(s, ('start', a, 0, 'valid'), cfg, f)
            if t.phase == 'closing' and s.phase == 'idle':
                return R3Node(t, (consumed, counts, (current, other), snap, rolled))
            return node
        if not r3_plan_fault(f, 'skip_prepare', current):
            return node       # preparation rejects a substituted target closure plan
        t = candidate(s, ('prepare', a, 0, 'valid'), cfg, f)
        if t is s:
            return node
        return R3Node(t, (consumed, counts, (current, other), snap, rolled))
    return r3_base_step(node, ev, cfg, args, None)


# ===== r3 S10 expected side: JSON labels and retained expected(); never candidate/r3_step =====
def r3_expected(node, ev, cfg, args):
    """Returns (expected retained field dict, expected r3 component)."""
    op, a, leg, tag = ev
    s = node.base
    consumed, counts, plans, snap, rolled = node.r3
    if op == 'r3_rollback':
        if snap is None or rolled is not None:
            return dict(vars(s)), node.r3
        return dict(vars(snap[0])), (snap[1], snap[2], snap[3], None, snap[4])
    if op == 'r3_variant':
        kind, field = tag.split('|')
        return r3_expected(node, (kind, a, leg, 'valid'), cfg, args)
    if op == 'r3_cert':
        kind, specimen = tag.split('|')
        if R3_CASES['certificates']['specimens'][specimen]['expected'] != 'as_valid':
            return dict(vars(s)), node.r3
        return r3_expected(node, (kind, a, leg, 'valid'), cfg, args)
    if op == 'r3_plan':
        kind, mode = tag.split('|')
        events = R3_CASES['slice_specific']['items'][0]['events']
        if events['r3_plan ' + tag] != 'as_valid':
            return dict(vars(s)), node.r3
        return r3_expected(node, (kind, a, 0, 'valid'), cfg, args)
    current, target = plans
    if tag == 'valid' and op == 'prepare' and target is not None and target != current:
        return dict(vars(s)), node.r3
    want = expected(s, ev, cfg)
    if tag != 'valid':
        return want, node.r3
    n = cfg['legs']
    keys, cnt, snp = set(consumed), list(counts), snap
    index = {'apply': lambda k: k, 'admin_ack': lambda k: n + k, 'current_ack': lambda k: 2 * n + k, 'resume': lambda k: 3 * n}
    item = None
    if op == 'apply' and want.get('applied') is True and s.applied is False:
        item = ('apply', s.step)
    if op == 'admin_ack' and want['step'] == s.step + 1:
        item = ('admin_ack', s.step)
    if op == 'current_ack' and want['current_ack'] != s.current_ack:
        item = ('current_ack', leg)
    if op == 'resume' and want['phase'] in ('opened', 'setup') and s.phase in ('done', 'cancelled'):
        item = ('resume', 0)
    if item is not None:
        keys.add(item)
        cnt[index[item[0]](item[1])] += 1
        if rolled is None and item[0] == args.r3_rollback:
            snp = (s, consumed, counts, plans, item)
        if snp is not None and args.r3_rollback == 'apply' and item[0] == 'admin_ack' and item[1] == snp[4][1]:
            snp = None
    if op == 'start' and s.phase == 'idle' and want['phase'] == 'closing':
        target = current
    if op == 'cancel' and want['phase'] == 'cancelled' and s.phase != 'cancelled':
        target = None
    return want, (tuple(sorted(keys, key=repr)), tuple(cnt), (current, target), snp, rolled)


def r3_checks(args, cfg, node):
    """Assertion side: consumption records recomputed from the state."""
    s = node.base
    consumed, counts, plans, snap, rolled = node.r3
    plan, n = cfg['plan'], cfg['legs']
    single = all(c <= 1 for c in counts)
    authenticated = all(len(k) == 2 and k[0] in ('apply', 'admin_ack', 'current_ack', 'resume') for k in consumed)
    present = {('apply', k): k < s.step or (k == s.step and s.applied) for k in range(plan)}
    present.update({('admin_ack', k): k < s.step for k in range(plan)})
    present.update({('current_ack', k): (s.current_ack >> k) % 2 == 1 for k in range(n)})
    present[('resume', 0)] = s.phase in ('opened', 'setup', 'sealed')
    once = single and all((item in consumed) == value for item, value in present.items()) and set(consumed) <= set(present)
    return {'r3_c1_single_use': single, 'r3_c1_key_authenticated': authenticated, 'r3_c4_once': once,
            'r3_inv23': plans[0] == args.r3_genesis_plan}


def explore_r3(args, spec):
    cfg = dict(legs=args.legs, plan=0 if args.empty else args.legs, plane=args.plane,
               remaining_permitted=not args.blocked, token_head=args.token_head)
    root = State(source=args.source)
    if args.plane == 'FAIL_SAFE':
        if cfg['plan']:
            root = State(phase='admin', closure=(1<<args.legs)-1, quiet=(1<<(args.legs+1))-1,
                         owner=True, target_final=True, step=1, mutations=1, irreversible=True, source=args.source)
        else:
            root = State(phase='current', closure=(1<<args.legs)-1, quiet=(1<<(args.legs+1))-1,
                         owner=True, target_final=True, prepared=(1<<args.legs)-1, current='target', source=args.source)
    node0 = r3_root(root, cfg, args)
    sel = args.assertion
    want_a = lambda name: sel == 'all' or sel == name
    retained_on = sel not in R3_ASSERTIONS
    states = [node0]; ids = {node0: 0}; depths = [0]; parent = {}; queue = collections.deque([0])
    reverse = [collections.defaultdict(set), collections.defaultdict(set)]
    all_reverse = collections.defaultdict(set)
    expanded = 0; edges = 0; closed = collections.Counter(); max_expanded = 0
    unspecified_exports = []; unspecified_export_attempts = 0
    tags = list(spec['hostile_tags'])
    alphabet = [(op, a, l, t) for op in spec['operations'] for a in (0, 1) for l in range(args.legs + 1)
                for t in tags if t not in ('foreignA', 'foreignB') or l == args.foreign_leg]
    r3_events = r3_alphabet(args, cfg)
    start = time.monotonic(); violation = None; cut = False
    bad0 = [k for k, ok in r3_checks(args, cfg, node0).items() if want_a(k) and not ok]
    if bad0:
        violation = {'assertions': bad0, 'before': node0, 'sid': 0}
    while queue and violation is None:
        if time.monotonic() - start >= args.seconds:
            cut = True; break
        sid = queue.popleft(); node = states[sid]; s = node.base; depth = depths[sid]
        if s.phase in ('done', 'cancelled', 'opened', 'retirement'):
            closed[depth] += 1
        for event in alphabet + r3_events:
            op, a, l, t = event; edges += 1
            actual = r3_step(node, event, cfg, args)
            want, want_r3 = r3_expected(node, event, cfg, args)
            if op == 'emit' and cfg['plane'] == 'FAIL_SAFE' and not cfg['remaining_permitted']:
                if t == 'valid' and s.phase == 'admin' and s.target_final and not s.exported and s.step < cfg['plan'] and l == s.step:
                    unspecified_export_attempts += 1
                if not s.exported and actual.base.exported:
                    unspecified_exports.append(dict(flag='export of a FAIL_SAFE-forbidden step — Part A unspecified', before=vars(s), event=event, actual=vars(actual.base), expected_export=None))
            av = vars(actual.base)
            state_ok = (want == av) if len(want) == len(av) else ({key: av[key] for key in want} == want)
            full_ok = state_ok and actual.r3 == want_r3
            bad = []
            if op == 'r3_variant':
                if want_a('r3_c1_variant') and not full_ok: bad.append('r3_c1_variant')
            elif op == 'r3_cert':
                if want_a('r3_c2_proof') and not full_ok: bad.append('r3_c2_proof')
                if want_a('r3_c2_state') and not state_ok: bad.append('r3_c2_state')
            elif op == 'r3_plan':
                if t.endswith('substitute'):
                    if want_a('r3_plan_refusal') and actual != node: bad.append('r3_plan_refusal')
                elif want_a('r3_plan_control') and not full_ok: bad.append('r3_plan_control')
            elif op == 'r3_rollback':
                if want_a('r3_c4_once') and not full_ok: bad.append('r3_c4_once')
            elif retained_on:
                if not full_ok:
                    bad.append(op)
                elif op in ('economic', 'setup_effect'):
                    obs = observation(s, op, l, cfg, args.fault)
                    wanted = (s.phase == 'opened') if op == 'economic' else (s.phase == 'setup' and l != args.legs and (s.ready // (2**l)) % 2 == 1)
                    if (obs if t == 'valid' else False) != (wanted if t == 'valid' else False):
                        bad.append(op)
            new = actual is not node and actual not in ids
            if new:
                bad += [k for k, ok in r3_checks(args, cfg, actual).items() if want_a(k) and not ok and k not in bad]
            if bad:
                violation = {'assertions': bad, 'before': node, 'event': event, 'actual': actual, 'expected': want, 'expected_r3': want_r3, 'sid': sid}
                break
            if new:
                if len(states) >= args.states:
                    cut = True; break
                ids[actual] = len(states); states.append(actual); depths.append(depth + 1); parent[ids[actual]] = (sid, event); queue.append(ids[actual])
            tid = sid if actual is node else ids[actual]
            all_reverse[tid].add(sid)
            if t == 'valid' and op not in ('cancel', 'fence_permission', 'recover', 'retire'):
                reverse[a][tid].add(sid)
        if violation or cut:
            break
        expanded += 1
        max_expanded = max(max_expanded, depth)
    properties = []; progress_failures = []; r3_progress = None
    if not violation and not cut:
        if retained_on:
            properties, progress_failures = progress_checks([x.base for x in states], reverse, args, cfg, set(spec['operations']))
            if progress_failures:
                violation = dict(progress_failures[0]); violation['assertions'] = [violation['assertion']]
        n = cfg['legs']
        goals = {i for i, x in enumerate(states) if x.r3[4] is not None and x.r3[1][r3_slot(x.r3[4][0], x.r3[4][1], n)] >= 1}
        reached = set(goals); work = collections.deque(goals)
        while work:
            for prev in all_reverse.get(work.popleft(), ()):
                if prev not in reached:
                    reached.add(prev); work.append(prev)

        def live(x):
            kind, k = x.r3[4]
            if kind == 'apply':
                return x.base.phase == 'admin' and x.base.step == k
            return x.base.phase in ('done', 'cancelled') and x.base.entitlement
        considered = [i for i, x in enumerate(states) if x.r3[4] is not None and live(x)]
        missing = [i for i in considered if i not in reached]
        r3_progress = dict(rolled_back_states=sum(1 for x in states if x.r3[4] is not None), considered=len(considered),
                           missing=len(missing), reconsumed_states=len(goals))
        if not violation and want_a('r3_c4_progress') and missing:
            violation = {'assertions': ['r3_c4_progress'], 'before': states[missing[0]], 'sid': missing[0],
                         'reason': 'no path to exactly one re-consumption after rollback'}
        if not violation and sel == 'r3_c4_progress' and not considered:
            violation = {'assertions': ['r3_c4_progress'], 'reason': 'no live post-rollback state reached', 'sid': 0}
    trace = []
    if violation:
        i = violation.pop('sid')
        while i:
            p, event = parent[i]; trace.append(event); i = p
        trace.reverse()
        if 'event' in violation:
            trace.append(violation['event'])
    blocked = (args.blocked and args.plane == 'FAIL_SAFE' and cfg['plan'] > 1) or args.token_head
    return dict(status='COUNTEREXAMPLE' if violation else 'INCOMPLETE' if cut else 'EXHAUSTED_BLOCKED' if blocked else 'EXHAUSTED',
                assertions=violation['assertions'] if violation else [], states=len(states), edges=edges, expanded=expanded,
                frontier=len(queue) + (1 if cut else 0), discovered_depth=max(depths), fully_expanded_max_depth=max_expanded,
                closed_state_depth=dict(sorted(closed.items())), seconds=time.monotonic() - start,
                violation=json.loads(json.dumps(violation, default=lambda o: vars(o) if dataclasses.is_dataclass(o) else str(o))) if violation else None,
                trace=trace, progress=properties, progress_failures=progress_failures, unspecified_exports=len(unspecified_exports),
                unspecified_export_attempts=unspecified_export_attempts, configuration=cfg, alphabet=len(alphabet), r3_alphabet=len(r3_events),
                r3_rollback=args.r3_rollback, r3_genesis_plan=args.r3_genesis_plan, r3_c4=r3_progress)
# ===== end r3 S10 =====


def first_consumers(texts, fault):
    requirements={
        'Q-L566':['C-N2','G5','O-N5','C2','D2','D4','B3','G8','G7','C3/G9'],
        'Q-L1337':['complete request','every token','native EGLD','loaded factory','optional interface','profile','atomicity','canonical parsing','canCreateMultiShard=false','E05','Normalize-once separate'],
        'Q-L1554':['producer','trigger','eligibility','identity','funding','work limits','persistent progress','idempotency','before implementation/oracle freeze'],
        'Q-L1555':['family','instance','phase','subject','target','dependency','required set','codec','KAT','before each consumer'],
    }
    cases=[]
    for binding,words in requirements.items():
        text=texts[binding]
        inputs=[('positive',text,True),('erased','',False),('foreign','Generic O inputs and F.3 closure at a later deadline.',False)]
        for word in words:inputs.append(('erase_'+word,text.replace(word,''),False))
        for name,body,want in inputs:
            actual=all(word in body for word in words)
            if fault=='ignore_erasure' and name=='erased':actual=True
            cases.append({'binding':binding,'case':name,'actual':actual,'expected':want})
            if actual!=want:return dict(status='COUNTEREXAMPLE',assertions=['first_consumers'],case=cases[-1],cases=len(cases))
    return dict(status='CHECKED_CASES',cases=len(cases),controls=cases,assertions=['first_consumers'])


def tables(args,spec):
    """Explicit finite first-consumer truth products; no graph helper imports."""
    count=collections.Counter()
    # F03: state fields are symbolic source facts, not a new numeric counter.
    before=('old_creator','retained_collection_counter','next_nonce','SupplyState','position_root')
    for admitted,failed in itertools.product((False,True),repeat=2):
        # Candidate moves only creator. Existing counters/roots are conserved.
        after=('new_creator',)+before[1:] if admitted and not failed else before
        if args.fault=='f03_reset_counter' and admitted and not failed:after=(after[0],'reset')+after[2:]
        if args.fault=='f03_partial_failure' and admitted and failed:after=('new_creator',)+before[1:]
        wanted=before if not admitted or failed else ('new_creator','retained_collection_counter','next_nonce','SupplyState','position_root')
        assertion='F03_atomic' if failed else 'F03_contract';count[assertion]+=1
        if (not args.only or args.only==assertion) and after!=wanted:return dict(status='COUNTEREXAMPLE',assertions=[assertion],case=[admitted,failed],actual=after,expected=wanted,cases=dict(count))
    # F05 independently enumerates joint predicate failures, including pairs.
    f05=['canonical_address','EOA_no_code','not_system_or_reserved','key_possession','target_role_binding','required_business_approvals','separate_native_consent','guardian_available_if_needed','exact_authoritative_locus','canonical_history']
    for bits in itertools.product((False,True),repeat=len(f05)):
        for context in ('key_profile_component','CEB_admission_requiring_reachable_account','action_requiring_native_consent'):
            required=[0,1,2,3,4,8,9]
            if context!='key_profile_component':required.extend([5,6])
            if context=='action_requiring_native_consent':required.append(7)
            if args.fault=='f05_omit_possession':required.remove(3)
            if args.fault=='f05_key_implies_guardian' and 7 in required:required.remove(7)
            if args.fault=='f05_universal_consent' and context=='key_profile_component':required.extend([6,7])
            if args.fault=='f05_waive_admission_consent' and context=='CEB_admission_requiring_reachable_account':required.remove(6)
            actual=all(bits[i] for i in required)
            wanted=(bits[0],bits[1],bits[2],bits[3],bits[4],bits[8],bits[9])==(True,)*7
            if context!='key_profile_component':wanted=wanted and bits[5:7]==(True,True)
            if context=='action_requiring_native_consent':wanted=wanted and bits[7]
            count['F05_admission']+=1
            if (not args.only or args.only=='F05_admission') and actual!=wanted:return dict(status='COUNTEREXAMPLE',assertions=['F05_admission'],case={'context':context,'predicates':dict(zip(f05,bits))},actual=actual,expected=wanted,cases=dict(count))
    # F07 local admission is independent of other-shard currentization. The
    # Boolean authority/account/CAS/canonical fields are admitted inputs, not KATs.
    for local,other,dependencies,authority,account,version,canonical in itertools.product((False,True),repeat=7):
        for phase in ('prepared','current','cancelled'):
            actual=local and dependencies and authority and account and version and canonical and phase=='current'
            if args.fault=='f07_global_barrier':actual=actual and other
            if args.fault=='f07_prepared_writer' and phase=='prepared':actual=local and dependencies and authority and account and version and canonical
            wanted=(phase,local,dependencies,authority,account,version,canonical)==('current',True,True,True,True,True,True)
            count['F07_contract']+=1
            if (not args.only or args.only=='F07_contract') and actual!=wanted:return dict(status='COUNTEREXAMPLE',assertions=['F07_contract'],case=[phase,local,other,dependencies,authority,account,version,canonical],actual=actual,expected=wanted,cases=dict(count))
    for locus in spec['domain_loci']:
        for tag,want in [('valid',True),('foreignA',False),('foreignB',False),('zero',False),('missing',False),('wrong_purpose',False)]:
            actual=tag=='valid'
            if args.fault=='domain_omit' and tag=='foreignA':actual=True
            count['domains']+=1
            if (not args.only or args.only=='domains') and actual!=want:return dict(status='COUNTEREXAMPLE',assertions=['domains'],case=[locus,tag],actual=actual,expected=want,cases=dict(count))
    # Independently declared phase/plane probes, including the idle FAIL_SAFE
    # state not reachable from a forward-only graph seed.
    cfg=dict(legs=1,plan=1,plane='FAIL_SAFE',remaining_permitted=True,token_head=False)
    for op,source in [('start',State()),('resume',State(phase='done',outcome='completed',entitlement=True))]:
        actual=candidate(source,(op,0,0,'valid'),cfg,args.fault)
        count[op]+=1
        if (not args.only or args.only==op) and vars(actual)!=vars(source):return dict(status='COUNTEREXAMPLE',assertions=[op],case='explicit idle/closed FAIL_SAFE probe',actual=vars(actual),expected=vars(source),cases=dict(count))
    fc=first_consumers(json.loads(Path(args.fields).read_text()),args.fault)
    if fc['status']=='COUNTEREXAMPLE' and (not args.only or args.only=='first_consumers'):return fc
    count['first_consumers']=fc['cases']
    return dict(status='CHECKED_CASES',cases=dict(count),assertions=list(count),first_consumer_controls=fc)


def main():
    p=argparse.ArgumentParser();p.add_argument('--spec',required=True);p.add_argument('--fields',required=True)
    p.add_argument('--mode',choices=['graph','tables','r3certs'],default='graph');p.add_argument('--legs',type=int,choices=[1,2,3],default=1)
    p.add_argument('--source',choices=['OPEN','SETUP','SETUP_SEALED'],default='OPEN');p.add_argument('--plane',choices=['NORMAL','FAIL_SAFE'],default='NORMAL')
    p.add_argument('--empty',action='store_true');p.add_argument('--blocked',action='store_true');p.add_argument('--token-head',action='store_true')
    p.add_argument('--foreign-leg',type=int,default=0);p.add_argument('--seconds',type=float,default=120);p.add_argument('--states',type=int,default=250000)
    p.add_argument('--fault',default='none');p.add_argument('--only',default='')
    p.add_argument('--r3',action='store_true');p.add_argument('--r3-cases');p.add_argument('--assertion',default='all')
    p.add_argument('--r3-rollback',choices=['resume','apply'],default='resume');p.add_argument('--r3-genesis-plan',choices=['burn-and-retire','preserve-and-close'],default='burn-and-retire')
    args=p.parse_args()
    if (args.r3 or args.mode=='r3certs') and not args.r3_cases:p.error('--r3-cases required')
    if args.r3 and args.only:p.error('--only is a retained selector; use --assertion with --r3')
    if args.assertion!='all' and (not args.r3 or args.assertion not in R3_ASSERTIONS):p.error('--assertion selects one r3 assertion with --r3')
    if args.fault in set(R3_C1_FAULTS)|set(R3_C2_FAULTS)|set(R3_C4_FAULTS)|set(R3_PLAN_FAULTS) and not (args.r3 or args.mode=='r3certs'):p.error('r3 fault requires --r3')
    if args.r3_cases:R3_CASES.update(r3_load_cases(args.r3_cases))
    if not 0<=args.foreign_leg<args.legs:p.error('foreign leg must be one configured execution leg')
    cap=900 if args.mode=='graph' and args.legs==3 and args.fault=='none' else 120
    if not 0<args.seconds<=cap or not 0<args.states<=250000:p.error('owner cap exceeded')
    spec=json.loads(Path(args.spec).read_text())
    result=r3_certificate_table(R3_CASES,args.fault) if args.mode=='r3certs' else explore(args,spec) if args.mode=='graph' else tables(args,spec)
    result.update(arguments=vars(args),checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),spec_sha256=hashlib.sha256(Path(args.spec).read_bytes()).hexdigest(),fields_sha256=hashlib.sha256(Path(args.fields).read_bytes()).hexdigest(),bounds=spec['bounds'])
    if args.r3_cases:result['r3_cases_sha256']=hashlib.sha256(Path(args.r3_cases).read_bytes()).hexdigest()
    print(json.dumps(result,sort_keys=True,ensure_ascii=False));return 1 if result['status']=='COUNTEREXAMPLE' else 2 if result['status']=='INCOMPLETE' else 0


if __name__=='__main__':
    raise SystemExit(main())
