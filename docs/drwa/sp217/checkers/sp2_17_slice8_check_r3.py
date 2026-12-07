#!/usr/bin/env python3
"""SEC-05 S8 finite decoded relation. Standard library only; no native execution.
Caps: 120 s/250000 states; 900 s only for healthy three-leg graphs.
A cutoff is incomplete, never proof. One selected foreign value leg per run.

r3 (7 Dec 2026): byte copy of the retained checker
qualification/tools/sec05/sp2_17_slice8_check.py (SHA-256
f29017e262c35ff43adf2d692b9cd0c8599872e2e450fcfb41caa8969b2bb5a9) extended with
executable defensive cases C-1 and C-2 from
evidence/f_lanes/SP2-17_HOSTILE_ADEQUACY_REVIEW.md. Without --r3 the retained
relation, alphabet and outputs are unchanged. With --r3 --r3-cases PATH the
alphabet adds unauthenticated-field variants (C-1) and certificate/proof
specimens (C-2); --model r3certs runs the bounded proof-admission table.
Expected r3 outcomes come from the cases JSON, never from transition code.
"""
import argparse
import collections
import hashlib
import itertools
import json
import pathlib
from pathlib import Path
import sys
import time
from typing import NamedTuple

class Request(NamedTuple):
    phase: int = 0
    origin: bool = False
    canonical: bool = False
    debit: tuple = ()
    credit: tuple = ()
    returned: tuple = ()
    bound: tuple = ()
    nonce: int = -1
    effect: bool = False
    taes: bool = False
    beneficiary: int = -1

class State(NamedTuple):
    nonce: int
    requests: tuple
    authority: bool = True
    resources: bool = True
    history: bool = True
    recipient: bool = True
    restricted: bool = False
    supply_delta: int = 0
    mode_changed: bool = False

class R3State(NamedTuple):
    """r3 only: the retained State fields plus (consumed keys, per-actor consumption counts).
    A separate class keeps retained State outputs byte-identical without --r3."""
    nonce: int
    requests: tuple
    authority: bool = True
    resources: bool = True
    history: bool = True
    recipient: bool = True
    restricted: bool = False
    supply_delta: int = 0
    mode_changed: bool = False
    r3: tuple = ((), (0,) * 6)

SAFETY = ('source_decision','source_atomic','nonce_journal','holder_identity',
          'batch_binding','origin_provenance','destination_current','destination_atomic',
          'outcome_exclusive','result_provenance','effect_lifetime','taes_lifetime',
          'receipt_no_value','refund_original','refund_atomic','replay','supply',
          'availability','restart','nonce_mode_continuity','conservation')
FAULTS = dict(zip(SAFETY, ('accept_bad_signature','partial_source','leak_nonce',
    'payer_is_holder','omit_batch_leg','early_origin','ignore_recipient',
    'partial_destination','double_outcome','early_result','early_close',
    'retain_taes','receipt_credit','redirect_refund','swallow_refund_failure',
    'replay_credit','mint_on_credit','timeout_close','forget_on_restart','reset_nonce_on_mode','drop_value')))

def put(state, actor, request):
    """Transition-only tuple update. Oracle and assertions never call it."""
    return state._replace(requests=state.requests[:actor]+(request,)+state.requests[actor+1:])

def initial(args=None):
    if args is not None and args.r3:
        return R3State(0,(Request(),Request()))
    return State(0,(Request(),Request()))

def alphabet(args, spec):
    # Static product: not one guard/phase/eligibility is inspected here.
    events=[]
    for a in range(2):
        for n in range(3):
            for tag in spec['source_tags']:
                events.append(('submit',a,n,tag,args.selected))
            for fail_leg in range(args.legs):
                events.append(('submit',a,n,'sourceFailure',fail_leg))
        events.append(('finalize',a,0,'valid',0))
        for tag in spec['forward_tags']:
            events.append(('forward',a,0,tag,args.selected))
        for leg in range(args.legs):
            events.append(('forward',a,0,'innerFailure',leg))
        events.append(('promote',a,0,'valid',0))
        for tag in spec['complete_tags']:
            events.append(('complete',a,0,tag,args.selected))
        events.append(('complete',a,0,'creditFailure',0))
    for field in ('authority','resources','history','recipient','restricted'):
        events.append(('toggle',0,0,field,0))
    events.extend([('delay',0,0,'valid',0),('restart',0,0,'valid',0),('mode_change',0,0,'valid',0)])
    if args.r3:
        events.extend(r3_alphabet(args))
    return tuple(events)

def transition(args, s, ev):
    op,a,n,tag,leg=ev
    f=args.fault
    q=tuple(x[3] for x in args.input_vector); r=s.requests[a]
    if op=='toggle': return s._replace(**{tag:not getattr(s,tag)}),'environment'
    if op=='mode_change':return s._replace(mode_changed=not s.mode_changed,nonce=0 if f=='reset_nonce_on_mode' else s.nonce),'mode_change'
    if op=='restart':
        if f=='forget_on_restart' and r.effect: return put(s,a,r._replace(effect=False)),'restart'
        return s,'restart'
    if op=='delay':
        if f=='timeout_close' and r.effect: return put(s,a,r._replace(effect=False)),'delay'
        return s,'delay'
    if op=='submit':
        valid = tag in ('valid','sourceFailure')
        if f=='accept_bad_signature' and tag=='badSignature': valid=True
        if f=='payer_is_holder' and tag=='feePayerOnly': valid=True
        if not valid or r.phase or not s.authority or not s.resources or s.restricted or s.mode_changed:
            return s,'denied'
        if args.mode=='mediated' and n!=s.nonce: return s,'denied'
        if args.route=='same' and not s.recipient: return s,'denied'
        reserved=s.nonce+1 if args.mode=='mediated' else s.nonce
        if tag=='sourceFailure':
            if f=='leak_nonce' and args.mode=='mediated': return s._replace(nonce=reserved),'rollback'
            if f=='partial_source' and leg>0:
                debit=tuple(q[i] if i<leg else 0 for i in range(args.legs))
                return put(s,a,r._replace(debit=debit)),'rollback'
            return s,'rollback'
        vector=args.input_vector
        bound=vector if f!='omit_batch_leg' else vector[:leg]+vector[leg+1:]
        if f=='reorder_batch':bound=tuple(reversed(vector))
        cross=args.route=='cross'
        nr=Request(1 if cross else 4,not cross,not cross,q,() if cross else q,(),bound,
                   n if args.mode=='mediated' else -1,cross,cross and args.mode=='mediated',a)
        return put(s._replace(nonce=reserved),a,nr),'accepted'
    if op=='finalize':
        if r.phase==1 and s.history: return put(s,a,r._replace(origin=True,beneficiary=1-a if f=='postcondition_phase' else r.beneficiary)),'origin'
        return s,'unavailable'
    if op=='forward':
        trusted=tag in ('valid','innerFailure','aged','sourceCertificateExpired','contractDestination','badEligibility','badFinancialCrime','badD4','badCapability')
        if not trusted or r.phase!=1 or not s.resources or not (r.origin or f=='early_origin'):
            return s,'unavailable'
        allow=(s.recipient or f=='ignore_recipient') and tag not in ('contractDestination','badEligibility','badFinancialCrime','badD4','badCapability')
        if allow and tag!='innerFailure':
            nr=r._replace(phase=2,credit=q,effect=False if f=='early_close' else r.effect)
            return put(s._replace(supply_delta=s.supply_delta+(1 if f=='mint_on_credit' else 0)),a,nr),'credited'
        credit=tuple(q[i] if i<leg else 0 for i in range(args.legs)) if f=='partial_destination' and tag=='innerFailure' and leg>0 else ()
        return put(s,a,r._replace(phase=3,credit=credit)),'return'
    if op=='promote':
        if r.phase in (2,3) and s.history:
            return put(s,a,r._replace(canonical=True)),'canonical'
        return s,'unavailable'
    if op=='complete':
        if f=='replay_credit' and r.phase==5 and tag=='valid':
            return put(s,a,r._replace(returned=tuple(v*2 for v in q))),'refunded'
        if tag not in ('valid','creditFailure') or r.phase not in (2,3) or not s.resources or not s.history:
            return s,'unavailable'
        if not r.canonical and f!='early_result': return s,'unavailable'
        if tag=='creditFailure':
            if f=='swallow_refund_failure' and r.phase==3:
                return put(s,a,r._replace(phase=5,effect=False,taes=False)),'refunded'
            return s,'rollback'
        refund=r.phase==3
        if f.startswith('stall_'):
            _,actor,slot=f.split('_')
            if a==int(actor): return s,'unavailable'
        nr=r._replace(phase=5 if refund else 4,effect=False,
            taes=r.taes if f=='retain_taes' else False,
            returned=() if f=='drop_value' and refund else q if refund or f in ('receipt_credit','double_outcome') else (),
            beneficiary=1-a if refund and f=='redirect_refund' else a)
        return put(s,a,nr),'refunded' if refund else 'settled'
    raise ValueError('unrecognised event')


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


# ===== r3 S8 defensive extension: C-1 and C-2 (transition side) =====
R3_CASES = {}
R3_CONSUMING = {'forward': ('credited', 'return'), 'complete': ('settled', 'refunded'), 'submit': ('accepted',)}
R3_SLOT = {'submit': 0, 'forward': 1, 'complete': 2}
R3_CONSUMER_WHEN = {'submit': 'mode mediated', 'forward': 'route cross', 'complete': 'route cross'}
R3_C1_FAULTS = ('r3_key_from_unbound', 'r3_skip_duplicate_check')
R3_ASSERTIONS = ('r3_c1_variant', 'r3_c1_single_use', 'r3_c1_key_authenticated', 'r3_c2_proof', 'r3_c2_state')


def r3_applies(args, when):
    return {'route cross': args.route == 'cross', 'mode mediated': args.mode == 'mediated'}[when]


def r3_alphabet(args):
    """Static r3 events: no state or guard is inspected."""
    events = []
    c1 = R3_CASES['c1']['consumers']
    for base in sorted(c1):
        if not r3_applies(args, c1[base]['applies_when']):
            continue
        for a in range(2):
            for field in c1[base]['unbound_fields']:
                for n in (range(3) if base == 'submit' else (0,)):
                    events.append(('r3_variant', a, n, base + '|' + field, 0))
    c2 = R3_CASES['c2']['consumers']
    for base in sorted(c2):
        if not r3_applies(args, c2[base]['applies_when']):
            continue
        roster = c2[base]['roster']
        for a in range(2):
            for specimen in sorted(R3_CASES['certificates']['specimen_data'][roster]):
                for n in (range(3) if base == 'submit' else (0,)):
                    events.append(('r3_cert', a, n, base + '|' + specimen, 0))
    return events


def r3_key(base, a, n, r, field, fault):
    """Transition-side consumption key: authenticated identity only."""
    key = ('submit', a, n) if base == 'submit' else (base, a, r.nonce, r.bound)
    if fault == 'r3_key_from_unbound':
        key = key + (field,)
    return key


def r3_union(consumed, key):
    return tuple(sorted(set(consumed) | {key}, key=repr))


def r3_count(t, a, base, key):
    consumed, counts = t.r3
    slot = 3 * a + R3_SLOT[base]
    return t._replace(r3=(r3_union(consumed, key), counts[:slot] + (counts[slot] + 1,) + counts[slot + 1:]))


def r3_already_consumed(base, r, n):
    if base == 'submit':
        return r.phase != 0 and r.nonce == n
    return r.phase in ((2, 3, 4, 5) if base == 'forward' else (4, 5))


def step(args, s, ev):
    """Transition entry point. Without --r3 this is exactly transition()."""
    if not args.r3:
        return transition(args, s, ev)
    op, a, n, tag, leg = ev
    if op == 'r3_variant':
        base, field = tag.split('|')
        r = s.requests[a]
        key = r3_key(base, a, n, r, field, args.fault)
        if key in s.r3[0] and args.fault != 'r3_skip_duplicate_check':
            return s, 'refused'
        if r3_already_consumed(base, r, n):
            # The lookup by key missed although the authenticated item was
            # consumed: the consumer opens a fresh record and applies again.
            twice = lambda v: tuple(2 * x for x in v)
            nr = {'submit': r._replace(debit=twice(r.debit)),
                  'forward': r._replace(credit=twice(r.credit)),
                  'complete': r._replace(returned=twice(r.returned))}[base]
            return r3_count(put(s, a, nr), a, base, key), 'second_consumption'
        t, out = transition(args, s, (base, a, n, 'valid', leg))
        if out in R3_CONSUMING[base]:
            t = r3_count(t, a, base, r3_key(base, a, n, t.requests[a], field, args.fault))
        return t, out
    if op == 'r3_cert':
        base, specimen = tag.split('|')
        roster_name = R3_CASES['c2']['consumers'][base]['roster']
        roster = R3_CASES['certificates']['rosters'][roster_name]
        cert = R3_CASES['certificates']['specimen_data'][roster_name][specimen]
        if not r3_admit(cert, roster, roster_name == 'consensus', args.fault):
            return s, 'refused'
        return step(args, s, (base, a, n, 'valid', leg))
    t, out = transition(args, s, ev)
    if op in R3_CONSUMING and out in R3_CONSUMING[op] and r3_applies(args, R3_CONSUMER_WHEN[op]):
        t = r3_count(t, a, op, r3_key(op, a, n, t.requests[a], None, args.fault))
    return t, out


def reference(args, spec, s, ev):
    """Independent expected table/phase relation; no transition helper calls."""
    op,a,n,tag,leg=ev;v=list(s);requests=list(s.requests);old=s.requests[a];new=list(old)
    vector=tuple(tuple(x) for x in list(itertools.permutations(spec['vectors'][args.layout+str(args.legs)]))[args.order]);q=tuple(x[3] for x in vector);out='unavailable'
    if op=='toggle':
        ix={'authority':2,'resources':3,'history':4,'recipient':5,'restricted':6}[tag]
        v[ix]=not v[ix];return tuple(v),'environment'
    if op=='mode_change':v[8]=not v[8];return tuple(v),'mode_change'
    if op in ('delay','restart'):return tuple(v),op
    if op=='submit':
        allowed=spec['source_tags'].get(tag,tag=='sourceFailure')
        denied=(not allowed,old[0]!=0,not s[2],not s[3],s[6],s[8],args.mode=='mediated' and n!=s[0],args.route=='same' and not s[5])
        if any(denied):return tuple(v),'denied'
        if tag=='sourceFailure':return tuple(v),'rollback'
        cross=args.route=='cross';v[0]=s[0]+int(args.mode=='mediated')
        new=[1 if cross else 4,not cross,not cross,q,() if cross else q,(),vector,n if args.mode=='mediated' else -1,cross,cross and args.mode=='mediated',a];out='accepted'
    elif op=='finalize':
        if old[0]==1 and s[4]:new[1]=True;out='origin'
    elif op=='forward':
        action=spec['forward_actions'][tag]
        if action!='unavailable' and old[0]==1 and old[1] and s[3]:
            if s[5] and action=='evaluate':new[0]=2;new[4]=q;out='credited'
            else:new[0]=3;new[4]=();out='return'
    elif op=='promote':
        if old[0] in (2,3) and s[4]:new[2]=True;out='canonical'
    elif op=='complete':
        allowed=spec['complete_tags'].get(tag,tag=='creditFailure')
        if allowed and old[0] in (2,3) and s[3] and s[4] and old[2]:
            if tag=='creditFailure':out='rollback'
            else:
                new[0]={2:4,3:5}[old[0]];new[8]=False;new[9]=False
                new[5]=q if old[0]==3 else ();new[10]=a
                out={2:'settled',3:'refunded'}[old[0]]
    requests[a]=tuple(new);v[1]=tuple(requests)
    return tuple(v),out

# ===== r3 S8 expected side (reads the cases JSON; never calls step/transition) =====
def expected_step(args, spec, s, ev):
    if not args.r3:
        return reference(args, spec, s, ev)
    op, a, n, tag, leg = ev
    c1 = R3_CASES['c1']['consumers']
    if op == 'r3_variant':
        base, field = tag.split('|')
        old = s[1][a]
        row = c1[base]
        consumed = old[0] in row['consumed_phases'] and (not row.get('match_presented_nonce') or old[7] == n)
        # An unauthenticated field has no authority: a consumed authenticated
        # item is refused with no change; otherwise the outcome is that of the
        # unvaried presentation.
        if consumed:
            return tuple(s), 'refused'
        return expected_step(args, spec, s, (base, a, n, 'valid', leg))
    if op == 'r3_cert':
        base, specimen = tag.split('|')
        if R3_CASES['certificates']['specimens'][specimen]['expected'] != 'as_valid':
            return tuple(s), 'refused'
        return expected_step(args, spec, s, (base, a, n, 'valid', leg))
    v, out = reference(args, spec, s, ev)
    if op in c1 and out in c1[op]['consuming_outcomes'] and r3_applies(args, c1[op]['applies_when']):
        consumed, counts = s[9]
        er = v[1][a]
        key = ('submit', a, n) if op == 'submit' else (op, a, er[7], er[6])
        index = 3 * a + ['submit', 'forward', 'complete'].index(op)
        counts = tuple(c + (1 if i == index else 0) for i, c in enumerate(counts))
        v = tuple(v[:9]) + ((tuple(sorted(set(consumed) | {key}, key=repr)), counts),)
    return v, out


def r3_authenticated_key(key, state):
    """Assertion side: recompute each recorded key from authenticated fields."""
    r = state.requests[key[1]]
    if key[0] == 'submit':
        return len(key) == 3 and key[2] == r.nonce
    return len(key) == 4 and key[2] == r.nonce and key[3] == r.bound


def assertions(args, old, ev, actual, output, expected, expected_out):
    op,a,n,tag,leg=ev;r=actual.requests[a];er=expected[1][a];q=tuple(x[3] for x in args.input_vector)
    # Exact postconditions, including no-op paths, live outside transition guards.
    checks={
      'source_decision':op!='submit' or output==expected_out,
      'source_atomic':op!='submit' or r.debit==er[3],
      'nonce_journal':actual.nonce==expected[0] and r.nonce==er[7],
      'holder_identity':tag!='feePayerOnly' or actual==old,
      'batch_binding':r.bound==er[6],
      'origin_provenance':op not in ('forward','finalize') or (r.origin==er[1] and r.phase==er[0]),
      'destination_current':op!='forward' or output==expected_out,
      'destination_atomic':r.credit==er[4],
      'outcome_exclusive':not(r.credit and r.returned) and all(0<=v<=q[i] for values in (r.credit,r.returned) for i,v in enumerate(values)),
      'result_provenance':op not in ('promote','complete') or (r.canonical==er[2] and (old.requests[a].canonical or r.phase==er[0])),
      'effect_lifetime':r.effect==er[8] and (r.phase==er[0] or op!='complete'),
      'taes_lifetime':r.taes==er[9],
      'receipt_no_value':not(op=='complete' and old.requests[a].phase==2) or r.returned==old.requests[a].returned,
      'refund_original':op!='complete' or r.beneficiary==er[10],
      'refund_atomic':not(op=='complete' and old.requests[a].phase==3) or (r.phase==er[0] and r.returned==er[5]),
      'replay':not(old.requests[a].phase in (4,5) and op in ('submit','forward','complete')) or actual==old,
      'supply':actual.supply_delta==0,
      'availability':op!='delay' or actual==old,
      'restart':op!='restart' or actual==old,
      'nonce_mode_continuity':op!='mode_change' or actual.nonce==old.nonce,
    }
    # Remaining environment fields, untouched actors, output and all fields are also checked.
    checks['conservation']=all(
        quantity-(request.debit[i] if len(request.debit)>i else 0)
        +(request.credit[i] if len(request.credit)>i else 0)
        +(request.returned[i] if len(request.returned)>i else 0)
        +((request.debit[i] if len(request.debit)>i else 0) if request.phase in (1,3) else 0)==quantity
        for request in actual.requests for i,quantity in enumerate(q))
    checks['exact_postcondition']=(actual==expected and output==expected_out)
    if args.r3:
        consumed,counts=actual.r3
        checks['r3_c1_variant']=op!='r3_variant' or (actual==expected and output==expected_out)
        checks['r3_c1_single_use']=all(c<=1 for c in counts)
        checks['r3_c1_key_authenticated']=all(r3_authenticated_key(k,actual) for k in consumed)
        checks['r3_c2_proof']=op!='r3_cert' or (actual==expected and output==expected_out)
        checks['r3_c2_state']=op!='r3_cert' or actual==expected  # protected state only, output ignored
    selected=checks if args.assertion=='all' else ({} if args.assertion.startswith('progress_') else {args.assertion:checks[args.assertion]})
    return [k for k,ok in selected.items() if not ok]

def recipient_transition(terminal,mask,fault):
    b=[bool(mask & (1<<i)) for i in range(8)]
    if terminal:
        if fault=='waive_d4':return b[7]
        if fault=='waive_token':return b[6]
        if fault=='waive_nothing':return all(b)
        return b[6] and b[7]
    if fault=='ordinary_waiver':return b[6] and b[7]
    return all(b)

def source_transition(mask,fault):
    # Actual decoded gate, independent of source_rows and its authoring code.
    b=[bool(mask & (1<<i)) for i in range(15)]
    if not b[0] and fault not in ('source_skip_signature','source_payer_authority'):return False
    if not b[1] or not b[2] or not b[5] or not b[6]:return False
    if b[4] and not b[3] and fault!='source_skip_optin':return False
    if b[7]!=b[8] and fault!='source_route_bypass':return False
    if b[7]:
        if not b[9]:return False
        if (not b[10] or not b[11]) and fault!='source_skip_nonce':return False
        if b[12] and fault!='source_allow_mediated_multi':return False
    if b[12]:
        if not b[13] and fault!='source_allow_two_ids':return False
        if not b[14] and fault!='source_allow_bad_egld':return False
    return True

def controls(spec):
    results=[]
    for k,x in spec['fields'].items():
        positive='; '.join(x['required']) # No Q-L prefix; each required clause separately retained.
        guard=lambda text:all(t in text for t in x['required']) and not any(t in text for t in x['foreign'])
        results.append({'binding':k,'positive':positive,'accepted':guard(positive),
          'erased':[{'clause':t,'detected':not guard('; '.join(y for y in x['required'] if y!=t))} for t in x['required']],
          'foreign':[{'clause':t,'detected':not guard(positive+'; '+t)} for t in x['foreign']]})
    return results

def goal(args,s,a,leg):
    r=s.requests[a];q=args.input_vector[leg][3]
    return r.phase in (4,5) and not r.effect and (len(r.credit)>leg and r.credit[leg]==q or len(r.returned)>leg and r.returned[leg]==q)

def explore(args,spec):
    start=time.monotonic();root=initial(args);states=[root];index={root:0};queue=collections.deque([0]);depth=[0];parents=[None];reverse=[[]];edges=0;outcomes=collections.Counter();closed=collections.Counter();expanded=0;witness=None;status='EXHAUSTED'
    events=alphabet(args,spec)
    while queue:
        if time.monotonic()-start>=args.seconds:status='CUTOFF_TIME';break
        i=queue.popleft();s=states[i]
        if all(goal(args,s,a,j) for a in range(2) for j in range(args.legs)):closed[depth[i]]+=1
        for ev in events:
            actual,out=step(args,s,ev);expected,eo=expected_step(args,spec,s,ev);outcomes[ev[0]+':'+out]+=1
            bad=assertions(args,s,ev,actual,out,expected,eo)
            edges+=1
            if bad:
                chain=[];p=i
                while parents[p] is not None:
                    prev,event=parents[p];chain.append(event);p=prev
                witness={'assertions':bad,'prefix':list(reversed(chain)),'event':ev,'before':s,'actual':actual,'expected':expected,'output':out,'expected_output':eo};status='COUNTEREXAMPLE';break
            j=index.get(actual)
            if j is None:
                if len(states)>=args.states:status='CUTOFF_STATES';break
                j=len(states);index[actual]=j;states.append(actual);depth.append(depth[i]+1);parents.append((i,ev));reverse.append([]);queue.append(j)
            if j!=i:reverse[j].append(i)
        if status!='EXHAUSTED':break
        expanded+=1
    progress=[]
    if status=='EXHAUSTED':
        for a in range(2):
            for leg in range(args.legs):
                reached={i for i,s in enumerate(states) if goal(args,s,a,leg)};pending=list(reached)
                while pending:
                    for i in reverse[pending.pop()]:
                        if i not in reached:reached.add(i);pending.append(i)
                missing=len(states)-len(reached);name=f'progress_{a}_{leg}'
                progress.append({'assertion':name,'states_without_own_continuation':missing})
                if missing and args.assertion in ('all',name):status='COUNTEREXAMPLE';witness={'assertions':[name],'unreachable_from':next(i for i in range(len(states)) if i not in reached)}
    return {'status':status,'states':len(states),'expanded':expanded,'edges':edges,'closed_depth':dict(sorted(closed.items())), 'frontier':len(queue),'unexpanded_states':len(states)-expanded,'max_depth':max(depth),'progress':progress,'witness':witness,'seconds_elapsed':time.monotonic()-start,'bounds':{'seconds':args.seconds,'states':args.states,'foreign_selected_leg':args.selected},'event_outcomes':dict(outcomes),'event_count':len(events),'assumptions':'Existential per-actor/per-leg continuation under eventual communication/finality, lawful available quorum, restored retained resources/history; not universal fairness or a deadline.'}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--spec',required=True);p.add_argument('--model',choices=('graph','fields','recipient','source','r3certs'),default='graph')
    p.add_argument('--mode',choices=('direct','mediated'),default='direct');p.add_argument('--route',choices=('same','cross'),default='cross')
    p.add_argument('--legs',type=int,choices=(1,2,3),default=1);p.add_argument('--selected',type=int,default=0)
    p.add_argument('--layout',choices=('standard','repeated'),default='standard');p.add_argument('--order',type=int,default=0)
    p.add_argument('--seconds',type=float,default=120);p.add_argument('--states',type=int,default=250000)
    p.add_argument('--fault',default='none');p.add_argument('--assertion',default='all')
    p.add_argument('--r3',action='store_true');p.add_argument('--r3-cases')
    args=p.parse_args()
    if (args.r3 or args.model=='r3certs') and not args.r3_cases:p.error('--r3-cases required')
    if args.r3_cases:R3_CASES.update(r3_load_cases(args.r3_cases))
    if args.selected not in range(args.legs):p.error('selected foreign leg outside vector')
    limit=900 if args.legs==3 and args.fault=='none' else 120
    if not 0<args.seconds<=limit or not 0<args.states<=250000:p.error('bounds exceed owner grant')
    if args.mode=='mediated' and args.legs!=1:p.error('mediated graph is a single transfer; multi denial is a hostile input')
    permitted=set(FAULTS.values())|{'none','stall_0_0','stall_1_0','stall_0_1','stall_1_1','stall_0_2','stall_1_2','waive_d4','waive_token','waive_nothing','ordinary_waiver','postcondition_phase','source_skip_signature','source_skip_optin','source_skip_nonce','source_allow_mediated_multi','source_allow_two_ids','source_allow_bad_egld','source_payer_authority','source_route_bypass','reorder_batch'}|set(R3_C1_FAULTS)|set(R3_C2_FAULTS)
    if args.fault not in permitted:p.error('unknown fault')
    specpath=pathlib.Path(args.spec);spec=json.loads(specpath.read_text());failed=False
    vectors=list(itertools.permutations(spec['vectors'][args.layout+str(args.legs)]))
    if args.order not in range(len(vectors)):p.error('order outside complete vector permutations')
    args.input_vector=tuple(tuple(x) for x in vectors[args.order])
    if args.model=='fields':
        rows=controls(spec);failed=not all(x['accepted'] and all(y['detected'] for y in x['erased']+x['foreign']) for x in rows);result={'status':'MISMATCH' if failed else 'MATCH','controls':rows}
    elif args.model=='source':
        mismatches=[]
        for row in spec['source_rows']:
            actual=source_transition(row['mask'],args.fault)
            if actual!=row['allow']:mismatches.append({'row':row,'actual':actual})
        failed=bool(mismatches);result={'status':'COUNTEREXAMPLE' if failed else 'EXHAUSTED','rows':len(spec['source_rows']),'mismatches':mismatches[:1]}
    elif args.model=='r3certs':
        result=r3_certificate_table(R3_CASES,args.fault);failed=result['status']!='CHECKED_CASES'
    elif args.model=='recipient':
        mismatches=[]
        for row in spec['recipient_rows']:
            actual=recipient_transition(row['terminal'],row['mask'],args.fault)
            if actual!=row['allow']:mismatches.append({'row':row,'actual':actual})
        failed=bool(mismatches);result={'status':'COUNTEREXAMPLE' if failed else 'EXHAUSTED','rows':len(spec['recipient_rows']),'mismatches':mismatches[:1]}
    else:
        valid=set(SAFETY)|{'exact_postcondition','all'}|{f'progress_{a}_{j}' for a in range(2) for j in range(args.legs)}|(set(R3_ASSERTIONS) if args.r3 else set())
        if args.assertion not in valid:p.error('unknown assertion')
        result=explore(args,spec);failed=result['status']!='EXHAUSTED'
    result.update({'checker_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),'spec_sha256':hashlib.sha256(specpath.read_bytes()).hexdigest(),'arguments':vars(args)})
    if args.r3_cases:result['r3_cases_sha256']=hashlib.sha256(pathlib.Path(args.r3_cases).read_bytes()).hexdigest()
    print(json.dumps(result,sort_keys=True));return 1 if failed else 0
if __name__=='__main__':sys.exit(main())
