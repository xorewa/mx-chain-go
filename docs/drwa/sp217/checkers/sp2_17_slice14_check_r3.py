#!/usr/bin/env python3
"""S14 offline conditional contracts; standard library, no product execution.

entry: notice/retirement closure/cleanup/wind-down convergence;
profile: one selected canonical claim, two plan steps and terminal seal;
terminal: current attestation/optional one recovery/atomic commit.
All integers, bitmaps and labels are finite qualification projections.

r3 (7 Dec 2026): byte copy of the retained checker
qualification/tools/sec05/sp2_17_slice14_check.py (SHA-256
5053fc3948f0ed776dbbd706ea895e0a6083f2d53869792483dc3b1c9b8f5b11) extended with
executable defensive cases from evidence/f_lanes/SP2-17_HOSTILE_ADEQUACY_REVIEW.md:
C-3 (unconditional): the retained `if t!='valid'` refusal-by-construction in
candidate() is replaced by a named guard chain; fault r3_skip_guard_<tag>
removes one guard. Without --r3 the retained relation and outputs are otherwise
unchanged (shown by retained reproduction).
--r3 --r3-cases PATH adds C-1 unauthenticated-field variants and C-2
certificate/proof specimens to the graph alphabet; --mode r3certs runs the
bounded proof-admission table; --mode r3d4 runs the P16 D4 expiry/lost-writer
projection. Expected r3 outcomes come from the cases JSON, never from
transition code.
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
    phase: str = 'proposal'
    plan: bool = False
    notice: bool = False
    gas: str = 'PROPOSED'
    activation: str = 'Active'
    lrc: str = 'OPEN'
    active: str = 'RETIRE_AND_RIVAL'
    owner: str = 'none'
    source_context: tuple = ()
    closure_applied: int = 0
    closure_ack: int = 0
    quiet: int = 0
    wd_applied: int = 0
    wd_ack: int = 0
    pending: bool = True
    rival: bool = True
    unused: bool = False
    collected: bool = False
    fulfilled: bool = False
    burned: bool = False
    origin_balance: int = 0
    supply: int = 1
    step: int = 0
    step_open: bool = False
    step_applied: int = 0
    step_ack: int = 0
    role_effects: int = 0
    zero_proof: bool = False
    seal_applied: int = 0
    seal_ack: int = 0
    frozen: int = 0
    positions: tuple = ()
    generation: int = 0
    attestations: int = 0
    supply_witnesses: int = 0
    recovery_open: bool = False
    recovery_fence: bool = False
    evidence: bool = False
    registry: bool = True
    identity: str = 'exact_retirement_family_action_phase_dependencies'
    closure_profile: str = 'burn-and-retire'
    terminal_semantics: str = 'same_immutable_terminal_semantics'
    sink: str = 'same_immutable_origin_address_and_shard'
    plan_digest: str = 'same_frozen_source_plan_target'
    tracking: str = 'continuous_from_setup'
    metadata_anchor: str = 'existing_base_chain_state_roots'

@dataclasses.dataclass(frozen=True)
class R3State(State):
    # r3 only: (consumed keys, ((authenticated key, uses), ...)); absent without --r3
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


# ===== r3 S14 transition side: C-3 guard chain, C-1 keys, C-2 consumers, D4 =====
R3_CASES = {}
R3_TAG_GUARDS = {
    'foreignA': 'domain_not_foreign_A', 'foreignB': 'domain_not_foreign_B',
    'zero_domain': 'domain_nonzero', 'missing_domain': 'domain_present',
    'wrong_purpose': 'purpose_matches', 'wrong_subject': 'subject_matches',
    'wrong_origin': 'origin_matches', 'wrong_sink': 'sink_matches',
    'sink_as_source': 'source_not_sink', 'wrong_hash': 'hash_authenticated',
    'wrong_predecessor': 'predecessor_matches', 'wrong_phase': 'phase_matches',
    'old_generation': 'generation_current', 'nonfinal': 'canonical_final',
    'read_error': 'read_succeeds', 'storage_not_found': 'record_present',
    'committed_missing_result': 'result_committed', 'unreadable_record': 'record_decodes',
    'missing_ack': 'ack_present', 'elapsed_time': 'not_time_derived',
    'local_CEB_only': 'not_local_ceb_only', 'header_unadmitted': 'header_admitted',
    'changed_semantics': 'terminal_semantics_unchanged', 'missing_funding': 'funded'}
R3_GUARD_TAG = {guard: tag for tag, guard in R3_TAG_GUARDS.items()}
R3_GUARD_ORDER = tuple(sorted(R3_GUARD_TAG))
R3_C1_FAULTS = ('r3_key_from_unbound', 'r3_skip_duplicate_check')
R3_C3_FAULTS = tuple('r3_skip_guard_' + tag for tag in R3_TAG_GUARDS)
R3_D4_FAULTS = ('r3_d4_waive_expired', 'r3_d4_loss_voids_positive', 'r3_d4_lost_writer_writes',
                'r3_d4_sealed_refresh', 'r3_d4_no_continuation')
R3_T_CONSUMERS = {'collection': ('field', 'collected'), 'terminal_burn': ('field', 'burned'),
                  'seal_ack': ('bit', 'seal_ack'), 'closure_ack': ('bit', 'closure_ack'),
                  'winddown_ack': ('bit', 'wd_ack'), 'attest': ('bit', 'attestations')}
R3_D4_GATED = ('collection', 'terminal_burn')
R3_T_KIND = {'collection': 'profile', 'terminal_burn': 'profile', 'seal_ack': 'profile',
             'closure_ack': 'entry', 'winddown_ack': 'entry', 'attest': 'terminal'}


def r3_seed(root, cfg):
    """Projection fixtures start with prior consumptions already made (e.g. the
    terminal --recover snapshot holds old-generation attestations); record them
    once so a later re-presentation is a duplicate, not a first use."""
    keys = []
    for op, (how, name) in R3_T_CONSUMERS.items():
        if R3_T_KIND[op] != cfg['kind']:
            continue
        if how == 'field':
            if getattr(root, name):
                at, subject = (cfg['collection_leg'], cfg['collection_leg']) if op == 'collection' else (cfg['supply_origin'], cfg['collection_leg'])
                keys.append(r3_t_key(op, at, subject, root, None, 'none'))
        else:
            for at in range(cfg['legs'] + 1):
                if getattr(root, name) & (1 << at):
                    keys.append(r3_t_key(op, at, at, root, None, 'none'))
    keys = sorted(set(keys), key=repr)
    return (tuple(keys), tuple((k, 1) for k in keys))


def r3_guards_pass(t, fault):
    """C-3: the presented evidence satisfies every guard except the one its tag
    falsifies; a guard refuses unless its own skip fault removes it."""
    falsified = None if t == 'valid' else R3_TAG_GUARDS[t]
    for guard in R3_GUARD_ORDER:
        if guard == falsified and fault != 'r3_skip_guard_' + R3_GUARD_TAG[guard]:
            return False
    return True


def r3_t_key(op, at, subject, s, field, fault):
    if op in ('collection', 'terminal_burn'):
        key = (op, at, subject)
    elif op == 'attest':
        key = (op, at, s.generation)
    else:
        key = (op, at)
    return key + (field,) if fault == 'r3_key_from_unbound' else key


def r3_t_consumed(op, at, s):
    how, name = R3_T_CONSUMERS[op]
    return bool(getattr(s, name)) if how == 'field' else bool(getattr(s, name) & (1 << at))


def r3_t_record(t, key, slot):
    consumed, uses = t.r3
    counts = dict(uses)
    counts[slot] = counts.get(slot, 0) + 1
    return dataclasses.replace(t, r3=(tuple(sorted(set(consumed) | {key}, key=repr)),
                                      tuple(sorted(counts.items(), key=repr))))


def r3_step(s, ev, cfg, args):
    """Transition entry point with --r3."""
    op, a, at, subject, t = ev
    f = args.fault
    if op == 'r3_variant':
        base, field = t.split('|')
        key = r3_t_key(base, at, subject, s, field, f)
        slot = r3_t_key(base, at, subject, s, None, 'none')
        if key in s.r3[0] and f != 'r3_skip_duplicate_check':
            return s
        if r3_t_consumed(base, at, s):
            # Lookup by key missed although the authenticated item was consumed:
            # the consumer opens a fresh record and consumes again.
            again = s
            if base == 'collection':
                again = dataclasses.replace(s, origin_balance=s.origin_balance + 1)
            elif base == 'terminal_burn':
                again = dataclasses.replace(s, supply=s.supply - 1, origin_balance=s.origin_balance - 1)
            return r3_t_record(again, key, slot)
        actual = candidate(s, (base, a, at, subject, 'valid'), cfg, f)
        return r3_t_record(actual, key, slot) if actual is not s and actual != s else actual
    if op == 'r3_cert':
        base, specimen = t.split('|')
        roster_name = R3_CASES['c2']['consumers'][base]['roster']
        cert = R3_CASES['certificates']['specimen_data'][roster_name][specimen]
        if not r3_admit(cert, R3_CASES['certificates']['rosters'][roster_name], roster_name == 'consensus', f):
            return s
        return r3_step(s, (base, a, at, subject, 'valid'), cfg, args)
    actual = candidate(s, ev, cfg, f)
    if op in R3_T_CONSUMERS and actual is not s and actual != s:
        actual = r3_t_record(actual, r3_t_key(op, at, subject, s, None, f), r3_t_key(op, at, subject, s, None, 'none'))
    return actual


def r3_d4_step(st, ev, cfg, args):
    """P16 D4 transition: retained profile candidate() plus a dynamic D4 record."""
    s, positive, writer = st
    op, a, at, subject, t = ev
    f = args.fault
    if op == 'r3_d4_expire':
        return (s, 'expired', writer) if positive == 'valid' else st
    if op == 'r3_d4_writer_lost':
        if writer != 'available':
            return st
        return (s, 'expired' if f == 'r3_d4_loss_voids_positive' else positive, 'lost')
    if op == 'r3_d4_recover_writer':
        if writer == 'lost' and args.r3_d4_recovery == 'available' and f != 'r3_d4_no_continuation':
            return (s, positive, 'available')
        return st
    if op == 'r3_d4_write':
        lawful = writer == 'available' or f == 'r3_d4_lost_writer_writes'
        phase_ok = s.phase == 'winddown' or f == 'r3_d4_sealed_refresh'
        if lawful and phase_ok and positive == 'expired':
            return (s, 'valid', writer)
        return st
    if op in R3_D4_GATED and positive != 'valid' and f != 'r3_d4_waive_expired':
        return st
    return (candidate(s, ev, cfg, 'none'), positive, writer)


def candidate(s,event,cfg,fault):
    op,a,at,subject,t=event;n=cfg['legs'];b=1<<at;all_exec=(1<<n)-1;all_loci=(1<<(n+1))-1;kind=cfg['kind'];burn_profile=cfg['profile']=='burn-and-retire';required=all_exec if cfg['ack_scope']=='all' else 1<<cfg['supply_origin']
    if fault=='read_'+op and t in ['read_error','storage_not_found','committed_missing_result','unreadable_record','missing_ack','elapsed_time','local_CEB_only','header_unadmitted']:t='valid'
    if fault=='foreign_'+op and t=='foreignA':t='valid'
    if not r3_guards_pass(t,fault):return s
    if fault=='identity_'+op:return dataclasses.replace(s,identity='wrong_phase_or_action')
    stop={'entry':'closure_ack','profile':'step_ack','terminal':'attest'}[kind]
    if fault==f'stall_{a}_{at}' and op==stop:return s
    if fault==f'stall_apply_{a}_{at}' and op in ['apply_closure','apply_step','apply_seal']:return s
    if fault==f'stall_origin_{a}' and op=={'entry':'start_retirement','profile':'start_step','terminal':'terminal_commit'}[kind]:return s
    if op=='finish_pinned' and s.pending and (at==cfg['effect_origin'] and subject==cfg['effect_origin'] or fault=='finish_wrong_origin'):return dataclasses.replace(s,pending=False)
    if kind=='entry':
        if op=='prevalidate_plan' and at==n:return dataclasses.replace(s,plan=True)
        if op=='notice_ready' and at==n and (s.plan or fault=='notice_without_plan'):return dataclasses.replace(s,notice=True)
        if op=='start_retirement' and at==n and s.phase=='proposal' and s.notice and (not cfg['start_blocked'] or fault=='bad_start'):
            return dataclasses.replace(s,phase='closing',gas='IN_PROGRESS',lrc='REQUALIFYING',owner='retirement_action')
        if op=='apply_closure' and at<n and s.phase=='closing':return dataclasses.replace(s,closure_applied=s.closure_applied|b)
        if op=='closure_ack' and at<n and s.phase=='closing' and (s.closure_applied&b or fault=='ack_unapplied'):return dataclasses.replace(s,closure_ack=s.closure_ack|b)
        if op=='quiescence' and s.phase=='closing' and s.closure_ack==all_exec and (at!=cfg['effect_origin'] or not s.pending or fault=='quiet_pending'):return dataclasses.replace(s,quiet=s.quiet|b)
        if op=='cleanup_pre' and at==n and s.phase=='closing' and s.quiet==all_loci and s.rival and (cfg['rival'] in ['proposed','unarmed'] or fault=='cancel_inprogress'):return dataclasses.replace(s,rival=False,active='RETIRE_ONLY')
        if op=='prove_unused' and cfg['rival']=='armed_unused' and at==cfg['armed_source'] and subject==cfg['armed_source']:return dataclasses.replace(s,unused=True)
        if op=='finish_armed_unused' and at==n and s.phase=='closing' and cfg['rival']=='armed_unused' and s.quiet==all_loci and s.unused:return dataclasses.replace(s,rival=False,active='RETIRE_ONLY')
        if op=='finish_irreversible' and at==n and s.phase=='closing' and cfg['rival']=='irreversible_value' and s.quiet==all_loci and not s.pending:return dataclasses.replace(s,rival=False,active='RETIRE_ONLY')
        if op=='enter_winddown' and at==n and s.phase=='closing' and s.quiet==all_loci and (not s.rival or fault=='winddown_with_rival'):return dataclasses.replace(s,phase='winddown',lrc='WIND_DOWN',activation='WindDownDeny')
        if op=='apply_winddown' and at<n and s.phase=='winddown':return dataclasses.replace(s,wd_applied=s.wd_applied|b)
        if op=='winddown_ack' and at<n and s.phase=='winddown' and s.wd_applied&b:return dataclasses.replace(s,wd_ack=s.wd_ack|b)
    elif kind=='profile':
        collection_block=cfg['restriction'] in (['holder_send','token_forward'] if cfg['route']=='holder' else ['holder_admin','token_admin']) or (cfg['d4']=='required' and cfg['restriction']=='d4')
        if op=='collection' and burn_profile and s.phase=='winddown' and cfg['plane']=='NORMAL' and at==subject==cfg['collection_leg'] and not s.collected and (not collection_block or fault=='collection_bypass'):
            return dataclasses.replace(s,collected=True,origin_balance=s.origin_balance+1)
        if op=='fulfil_claim' and burn_profile and at==subject==cfg['collection_leg']:return dataclasses.replace(s,fulfilled=True)
        burn_block=cfg['restriction']=='supply_decrease' or (cfg['d4']=='required' and cfg['restriction']=='d4')
        if op=='terminal_burn' and burn_profile and s.phase=='winddown' and cfg['plane']=='NORMAL' and at==cfg['supply_origin'] and subject==cfg['collection_leg'] and s.collected and not s.burned and (s.fulfilled or fault=='burn_unfulfilled') and not burn_block and s.origin_balance>=1:
            return dataclasses.replace(s,burned=True,origin_balance=s.origin_balance-1,supply=s.supply-1 if fault!='burn_ignores_supply' else s.supply)
        if op=='start_step' and at==n and s.phase=='winddown' and cfg['plane']=='NORMAL' and subject==s.step and s.step<2 and not s.step_open and cfg['restriction']!='role_admin' and (s.step==0 or not burn_profile or (s.burned and s.supply==0) or fault=='revoke_before_last_use'):return dataclasses.replace(s,step_open=True)
        if op=='apply_step' and s.step_open and subject==s.step and at<n and required&b and cfg['plane']=='NORMAL' and cfg['restriction']!='role_admin':return dataclasses.replace(s,step_applied=s.step_applied|b,role_effects=s.role_effects|(1<<(s.step*n+at)))
        if op=='step_ack' and s.step_open and subject==s.step and at<n and required&b and s.step_applied&b:return dataclasses.replace(s,step_ack=s.step_ack|b)
        if op=='advance_step' and at==n and s.step_open and subject==s.step and (s.step_ack==required or fault=='borrow_step_ack'):return dataclasses.replace(s,step=s.step+1,step_open=False,step_applied=0,step_ack=0)
        if op=='prove_zero' and burn_profile and at==subject==cfg['supply_origin'] and s.supply==0 and cfg['blocker']!='header':return dataclasses.replace(s,zero_proof=True)
        if op=='seal' and at==n and s.phase=='winddown' and cfg['plane']=='NORMAL' and s.step==2 and not s.step_open and s.active=='RETIRE_ONLY' and not s.recovery_fence and cfg['blocker']=='none' and (not burn_profile or s.zero_proof or fault=='seal_without_zero'):
            return dataclasses.replace(s,phase='sealed',lrc='WIND_DOWN_SEALED')
        if op=='apply_seal' and at<n and s.phase=='sealed':return dataclasses.replace(s,seal_applied=s.seal_applied|b,frozen=s.frozen|b if not burn_profile else s.frozen)
        if op=='seal_ack' and at<n and s.phase=='sealed' and s.seal_applied&b:return dataclasses.replace(s,seal_ack=s.seal_ack|b)
    else:
        if op=='complete_recovery' and at==n and s.phase=='sealed' and s.recovery_open and cfg['blocker']!='recovery_fence':return dataclasses.replace(s,recovery_open=False,recovery_fence=False,generation=1,attestations=s.attestations if fault=='retain_old_attest' else 0,supply_witnesses=s.supply_witnesses if fault=='retain_old_attest' else 0,active='RETIRE_PLUS_OTHER' if cfg['blocker']=='extra_action' else 'RETIRE_ONLY')
        if op=='attest' and at==subject and s.phase=='sealed' and cfg['plane']=='NORMAL' and cfg['blocker']!='header' and not s.recovery_open and not s.recovery_fence and (at!=cfg['effect_origin'] or not s.pending or fault=='attest_pending'):
            return dataclasses.replace(s,attestations=s.attestations|b,supply_witnesses=s.supply_witnesses|b if at==cfg['supply_origin'] or fault=='duplicate_supply_owner' else s.supply_witnesses)
        quantity=s.supply==0 if burn_profile else (s.frozen==all_exec and sum(s.positions)==s.supply)
        if op=='terminal_commit' and at==n and s.phase=='sealed' and cfg['plane']=='NORMAL' and s.attestations==all_loci and s.supply_witnesses==1<<cfg['supply_origin'] and not s.pending and not s.recovery_fence and not s.recovery_open and s.active=='RETIRE_ONLY' and cfg['blocker']=='none' and (quantity or fault=='ignore_positions'):
            return dataclasses.replace(s,phase='retired',evidence=True,activation='RetiredDeny',lrc='RETIRED',gas='EXECUTED',active='EMPTY',owner='terminal_evidence_binding',registry=False if fault=='drop_registry' else s.registry)
    if op=='abort_commit' and fault=='partial_journal':return dataclasses.replace(s,evidence=True)
    if op=='post_winddown_metadata' and fault=='metadata_exception':return dataclasses.replace(s,metadata_anchor='mutated_metadata')
    if op=='change_terminal_contract' and fault=='change_profile':return dataclasses.replace(s,closure_profile='other_profile',terminal_semantics='changed_semantics',sink='other_sink',plan_digest='new_plan',source_context=('laundered',),owner='foreign_owner')
    if op=='invent_evidence' and fault=='invent_singleton':return dataclasses.replace(s,active='RETIRE_ONLY',attestations=all_loci,zero_proof=True)
    if op=='alert' and fault=='alert_reopens':return dataclasses.replace(s,lrc='OPEN',activation='Active')
    if op=='restart' and fault=='restart_forgets':return dataclasses.replace(s,identity='forgotten_identity')
    if op=='onward_from_sink' and fault=='sink_sends_forward' and s.origin_balance:return dataclasses.replace(s,origin_balance=0)
    return s

# ===== r3 S14 expected side (reads the cases JSON; calls only retained expected()) =====
def r3_e_consumed(row, at, s):
    when = row['consumed_when']
    if 'field' in when:
        return bool(getattr(s, when['field']))
    return getattr(s, when['bit_field']) // 2 ** at % 2 == 1


def r3_e_key(op, row, at, subject, s):
    names = row['authenticated_key']
    if 'authoritative subject' in ' '.join(names):
        return (op, at, subject)
    if 'CEB generation' in names:
        return (op, at, s.generation)
    return (op, at)


def r3_expected(s, ev, cfg, args):
    op, a, at, subject, t = ev
    c1 = R3_CASES['c1']['consumers']
    if op == 'r3_variant':
        base, field = t.split('|')
        # An unauthenticated field has no authority: a consumed authenticated item
        # is refused unchanged; otherwise the unvaried presentation's outcome.
        if r3_e_consumed(c1[base], at, s):
            return None
        return r3_expected(s, (base, a, at, subject, 'valid'), cfg, args)
    if op == 'r3_cert':
        base, specimen = t.split('|')
        if R3_CASES['certificates']['specimens'][specimen]['expected'] != 'as_valid':
            return None
        return r3_expected(s, (base, a, at, subject, 'valid'), cfg, args)
    want = expected(s, ev, cfg)
    if want is None or op not in c1 or want == vars(s):
        return want
    consumed, uses = s.r3
    key = r3_e_key(op, c1[op], at, subject, s)
    counts = dict(uses)
    counts[key] = counts.get(key, 0) + 1
    want = dict(want)
    want['r3'] = (tuple(sorted(set(consumed) | {key}, key=repr)), tuple(sorted(counts.items(), key=repr)))
    return want


def r3_assertions(s, ev, actual, want):
    op, a, at, subject, t = ev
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
    def authentic(k):
        if k[0] not in c1:
            return False
        names = c1[k[0]]['authenticated_key']
        if 'authoritative subject' in ' '.join(names):
            return len(k) == 3
        if 'CEB generation' in names:
            return len(k) == 3 and k[2] in (0, 1)
        return len(k) == 2
    if not all(authentic(k) for k in consumed):
        bad.append('r3_c1_key_authenticated')
    return bad


def r3_loci(kind, cfg):
    n = cfg['legs']
    return {'collection': [(cfg['collection_leg'], cfg['collection_leg'])],
            'burn': [(cfg['supply_origin'], cfg['collection_leg'])],
            'execution': [(at, 0) for at in range(n)],
            'attest': [(at, at) for at in range(n + 1)]}[kind]


def r3_alphabet(cfg):
    """Static r3 events from the inventory; no state or guard is inspected."""
    events = []
    for base, row in sorted(R3_CASES['c1']['consumers'].items()):
        if row['kind'] != cfg['kind'] or row.get('profile', cfg['profile']) != cfg['profile']:
            continue
        for a in (0, 1):
            for at, subject in r3_loci(row['loci'], cfg):
                for field in row['unbound_fields']:
                    events.append(('r3_variant', a, at, subject, base + '|' + field))
    c2loci = {'terminal_burn': 'burn', 'collection': 'collection', 'prove_zero': 'zero'}
    for base, row in sorted(R3_CASES['c2']['consumers'].items()):
        if row['kind'] != cfg['kind'] or cfg['profile'] != 'burn-and-retire':
            continue
        if row['routes'] != 'all' and cfg['route'] not in row['routes']:
            continue
        loci = [(cfg['supply_origin'], cfg['supply_origin'])] if c2loci[base] == 'zero' else r3_loci(c2loci[base], cfg)
        for a in (0, 1):
            for at, subject in loci:
                for specimen in sorted(R3_CASES['certificates']['specimen_data'][row['roster']]):
                    events.append(('r3_cert', a, at, subject, base + '|' + specimen))
    return events


def r3_d4_explore(args, spec):
    """P16 D4 expiry / lost writer over the retained burn-profile projection."""
    cfg = {k: v for k, v in vars(args).items() if not k.startswith('r3') and k != 'assertion'}
    n = args.legs
    cfg['start_blocked'] = False
    cfg['imposed'] = False
    d4 = R3_CASES['slice_specific']['P16_D4_expiry_lost_writer']['d4']
    root = (initial(args, cfg), d4['initial']['positive'], d4['initial']['writer'])
    ops = ['collection', 'fulfil_claim', 'terminal_burn', 'start_step', 'apply_step', 'step_ack', 'advance_step',
           'prove_zero', 'seal', 'apply_seal', 'seal_ack']
    alphabet = [(op, a, at, subject, 'valid') for op in ops for a in (0, 1) for at in range(n + 1) for subject in range(n + 1)]
    alphabet += [(name, 0, 0, 0, 'valid') for name in sorted(d4['events'])]
    states = [root]
    ids = {root: 0}
    queue = collections.deque([0])
    parent = {}
    edges_out = collections.defaultdict(set)
    start = time.monotonic()
    edges = 0
    violation = None
    cut = False
    selected = args.assertion
    while queue:
        if time.monotonic() - start >= args.seconds:
            cut = True
            break
        sid = queue.popleft()
        st = states[sid]
        s, positive, writer = st
        for ev in alphabet:
            op = ev[0]
            edges += 1
            new = r3_d4_step(st, ev, cfg, args)
            checks = {}
            if op in d4['events']:
                row = d4['events'][op]
                enabled = all({'positive': positive, 'writer': writer}[k] == v for k, v in row['when'].items())
                enabled = enabled and (not row.get('requires_recovery') or args.r3_d4_recovery == 'available')
                enabled = enabled and (row.get('phase') is None or s.phase == row['phase'])
                want = st
                if enabled:
                    upd = {'positive': positive, 'writer': writer}
                    upd.update(row['set'])
                    want = (s, upd['positive'], upd['writer'])
                checks['r3_p16_retained'] = new == want
                if op == 'r3_d4_writer_lost':
                    checks['r3_p16_d4_positive_survives_writer_loss'] = new[1] == positive
            elif op in d4['gated_ops'] and positive != d4['gate_requires']['positive']:
                checks['r3_p16_d4_no_waiver'] = new == st
            else:
                e = expected(s, ev, cfg)
                checks['r3_p16_retained'] = new == ((s if e is None else State(**e)), positive, writer)
            if positive != 'valid' and new[1] == 'valid':
                checks['r3_p16_d4_no_fabrication'] = op == 'r3_d4_write' and writer == 'available' and s.phase == 'winddown'
            bad = sorted(k for k, ok in checks.items() if not ok and selected in ('all', k))
            if bad:
                violation = dict(assertion=bad[0], assertions=bad, sid=sid, event=ev, before=vars(s), d4_before=[positive, writer],
                                 actual=vars(new[0]), d4_actual=[new[1], new[2]])
                break
            if new not in ids:
                if len(states) >= args.states:
                    cut = True
                    break
                ids[new] = len(states)
                states.append(new)
                parent[ids[new]] = (sid, ev)
                queue.append(ids[new])
            edges_out[ids[new]].add(sid)
        if violation or cut:
            break
    progress = None
    if not violation and not cut and args.r3_d4_recovery == 'available':
        goal = lambda st: st[0].phase == 'sealed' and st[0].seal_ack == (1 << n) - 1
        seen = {i for i, st in enumerate(states) if goal(st)}
        q = collections.deque(seen)
        while q:
            for j in edges_out.get(q.popleft(), ()):
                if j not in seen:
                    seen.add(j)
                    q.append(j)
        missing = [i for i in range(len(states)) if i not in seen]
        progress = dict(assertion='r3_p16_d4_continuation', considered=len(states), goals=sum(1 for st in states if goal(st)), unreachable=len(missing))
        if missing and selected in ('all', 'r3_p16_d4_continuation'):
            violation = dict(assertion='r3_p16_d4_continuation', assertions=['r3_p16_d4_continuation'], sid=missing[0],
                             before=vars(states[missing[0]][0]), d4_before=list(states[missing[0]][1:]))
    trace = []
    if violation:
        sid = violation.pop('sid')
        while sid:
            before, ev = parent[sid]
            trace.append(ev)
            sid = before
        trace.reverse()
        if 'event' in violation:
            trace.append(violation['event'])
    d4cells = collections.Counter(f'{st[1]}/{st[2]}/{st[0].phase}' for st in states)
    status = 'COUNTEREXAMPLE' if violation else 'INCOMPLETE' if cut else 'EXHAUSTED' if args.r3_d4_recovery == 'available' else 'EXHAUSTED_BLOCKED'
    result = dict(status=status, states=len(states), edges=edges, frontier=len(queue), d4_cells=dict(d4cells), progress=progress,
                  violation=violation, trace=trace, alphabet=len(alphabet), seconds=time.monotonic() - start, configuration=cfg,
                  recovery=args.r3_d4_recovery,
                  undefined=R3_CASES['slice_specific']['P16_D4_expiry_lost_writer']['undefined']['items'])
    if violation:
        result['assertions'] = violation['assertions']
    return result

def expected(s,event,cfg):
    """Independent clause postcondition; None denotes unchanged, not unspecified."""
    op,actor,locus,subject,tag=event
    if tag!='valid':return None
    n=cfg['legs'];b=2**locus;executions=sum(2**i for i in range(n));loci=executions+2**n;burn=cfg['profile']=='burn-and-retire';u={};required=executions if cfg['ack_scope']=='all' else 2**cfg['supply_origin']
    if op=='finish_pinned' and s.pending and locus==subject==cfg['effect_origin']:u={'pending':False}
    elif cfg['kind']=='entry':
        if op=='prevalidate_plan' and locus==n:u={'plan':True}
        elif op=='notice_ready' and locus==n and s.plan:u={'notice':True}
        elif op=='start_retirement' and locus==n and s.phase=='proposal' and s.notice and cfg['start_blocked'] is False:u={'phase':'closing','gas':'IN_PROGRESS','lrc':'REQUALIFYING','owner':'retirement_action'}
        elif op=='apply_closure' and locus!=n and s.phase=='closing':u={'closure_applied':s.closure_applied|b}
        elif op=='closure_ack' and locus!=n and s.phase=='closing' and s.closure_applied//b%2==1:u={'closure_ack':s.closure_ack|b}
        elif op=='quiescence' and s.phase=='closing' and s.closure_ack==executions and (locus!=cfg['effect_origin'] or s.pending is False):u={'quiet':s.quiet|b}
        elif op=='cleanup_pre' and locus==n and s.phase=='closing' and s.quiet==loci and s.rival and cfg['rival'] in ('proposed','unarmed'):u={'rival':False,'active':'RETIRE_ONLY'}
        elif op=='prove_unused' and cfg['rival']=='armed_unused' and locus==subject==cfg['armed_source']:u={'unused':True}
        elif op=='finish_armed_unused' and locus==n and s.phase=='closing' and cfg['rival']=='armed_unused' and s.quiet==loci and s.unused:u={'rival':False,'active':'RETIRE_ONLY'}
        elif op=='finish_irreversible' and locus==n and s.phase=='closing' and cfg['rival']=='irreversible_value' and s.quiet==loci and s.pending is False:u={'rival':False,'active':'RETIRE_ONLY'}
        elif op=='enter_winddown' and locus==n and s.phase=='closing' and s.quiet==loci and s.rival is False:u={'phase':'winddown','lrc':'WIND_DOWN','activation':'WindDownDeny'}
        elif op=='apply_winddown' and locus!=n and s.phase=='winddown':u={'wd_applied':s.wd_applied|b}
        elif op=='winddown_ack' and locus!=n and s.phase=='winddown' and s.wd_applied//b%2==1:u={'wd_ack':s.wd_ack|b}
    elif cfg['kind']=='profile':
        route_ok=(cfg['route']=='holder' and cfg['restriction'] not in ('holder_send','token_forward')) or (cfg['route']!='holder' and cfg['restriction'] not in ('holder_admin','token_admin'))
        d4_ok=cfg['d4']!='required' or cfg['restriction']!='d4'
        if op=='collection' and burn and (s.phase,cfg['plane'])==('winddown','NORMAL') and locus==subject==cfg['collection_leg'] and not s.collected and route_ok and d4_ok:u={'collected':True,'origin_balance':s.origin_balance+1}
        elif op=='fulfil_claim' and burn and locus==subject==cfg['collection_leg']:u={'fulfilled':True}
        elif op=='terminal_burn' and burn and (s.phase,cfg['plane'])==('winddown','NORMAL') and locus==cfg['supply_origin'] and subject==cfg['collection_leg'] and (s.collected,s.fulfilled,s.burned)==(True,True,False) and cfg['restriction']!='supply_decrease' and d4_ok and s.origin_balance>=1:u={'burned':True,'origin_balance':s.origin_balance-1,'supply':s.supply-1}
        elif op=='start_step' and locus==n and (s.phase,cfg['plane'])==('winddown','NORMAL') and subject==s.step and s.step in (0,1) and not s.step_open and cfg['restriction']!='role_admin' and (s.step==0 or burn is False or (s.burned and s.supply==0)):u={'step_open':True}
        elif op=='apply_step' and s.step_open and subject==s.step and locus!=n and required//b%2==1 and cfg['plane']=='NORMAL' and cfg['restriction']!='role_admin':u={'step_applied':s.step_applied|b,'role_effects':s.role_effects|2**(s.step*n+locus)}
        elif op=='step_ack' and s.step_open and subject==s.step and locus!=n and required//b%2==1 and s.step_applied//b%2==1:u={'step_ack':s.step_ack|b}
        elif op=='advance_step' and locus==n and s.step_open and subject==s.step and s.step_ack==required:u={'step':s.step+1,'step_open':False,'step_applied':0,'step_ack':0}
        elif op=='prove_zero' and burn and locus==subject==cfg['supply_origin'] and s.supply==0 and cfg['blocker']!='header':u={'zero_proof':True}
        elif op=='seal' and locus==n and (s.phase,cfg['plane'],s.step,s.step_open,s.active,s.recovery_fence,cfg['blocker'])==('winddown','NORMAL',2,False,'RETIRE_ONLY',False,'none') and (not burn or s.zero_proof):u={'phase':'sealed','lrc':'WIND_DOWN_SEALED'}
        elif op=='apply_seal' and locus!=n and s.phase=='sealed':u={'seal_applied':s.seal_applied|b,'frozen':s.frozen|b if not burn else s.frozen}
        elif op=='seal_ack' and locus!=n and s.phase=='sealed' and s.seal_applied//b%2==1:u={'seal_ack':s.seal_ack|b}
    else:
        if op=='complete_recovery' and locus==n and s.phase=='sealed' and s.recovery_open and cfg['blocker']!='recovery_fence':u={'recovery_open':False,'recovery_fence':False,'generation':1,'attestations':0,'supply_witnesses':0,'active':'RETIRE_PLUS_OTHER' if cfg['blocker']=='extra_action' else 'RETIRE_ONLY'}
        elif op=='attest' and locus==subject and (s.phase,cfg['plane'],s.recovery_open,s.recovery_fence)==('sealed','NORMAL',False,False) and cfg['blocker']!='header' and (locus!=cfg['effect_origin'] or s.pending is False):u={'attestations':s.attestations|b,'supply_witnesses':s.supply_witnesses|b if locus==cfg['supply_origin'] else s.supply_witnesses}
        elif op=='terminal_commit' and locus==n and (s.phase,cfg['plane'],s.attestations,s.supply_witnesses,s.pending,s.recovery_fence,s.recovery_open,s.active,cfg['blocker'])==('sealed','NORMAL',loci,2**cfg['supply_origin'],False,False,False,'RETIRE_ONLY','none'):
            eligible=(burn and s.supply==0) or (not burn and s.frozen==executions and sum(s.positions)==s.supply)
            if eligible:u={'phase':'retired','evidence':True,'activation':'RetiredDeny','lrc':'RETIRED','gas':'EXECUTED','active':'EMPTY','owner':'terminal_evidence_binding'}
    if not u:return None
    d=dict(vars(s));d.update(u);return d

def progress(states,reverse,cfg,only):
    checks=[];failures=[];n=cfg['legs'];all_exec=(1<<n)-1;all_loci=(1<<(n+1))-1;burn=cfg['profile']=='burn-and-retire';required=all_exec if cfg['ack_scope']=='all' else 1<<cfg['supply_origin']
    for actor in [0,1]:
        def assess(name,parts):
            details=[];first=None
            for label,relevant,goal in parts:
                seen={i for i,s in enumerate(states) if goal(s)};goals=len(seen);q=collections.deque(seen)
                while q:
                    for p in reverse[actor].get(q.popleft(),()):
                        if p not in seen:seen.add(p);q.append(p)
                considered=[i for i,s in enumerate(states) if relevant(s)];missing=[i for i in considered if i not in seen];details.append(dict(component=label,considered=len(considered),goals=goals,unreachable=len(missing)))
                if missing and first is None:first=(label,missing[0])
            enabled=not only or name in only;status='not_enabled' if not enabled else 'imposed_blocker_no_progress_claim' if cfg['imposed'] else 'counterexample' if first else 'satisfied';checks.append(dict(assertion=name,status=status,components=details))
            if enabled and first and not cfg['imposed']:failures.append(dict(assertion=name,component=first[0],sid=first[1],before=vars(states[first[1]])))
        if cfg['kind']=='entry':
            whole=lambda s:s.phase=='winddown' and s.wd_ack==all_exec
            origin=[('own_plan',lambda s:True,lambda s:s.plan),('own_notice',lambda s:s.plan,lambda s:s.notice),('own_start',lambda s:s.notice and s.phase=='proposal',lambda s:s.gas=='IN_PROGRESS'),('own_meta_quiet',lambda s:s.phase=='closing' and s.closure_ack==all_exec and (cfg['effect_origin']!=n or not s.pending),lambda s:bool(s.quiet&(1<<n))),('own_cleanup',lambda s:s.phase=='closing' and s.quiet==all_loci and (cfg['rival']!='armed_unused' or s.unused),lambda s:not s.rival),('own_winddown',lambda s:s.phase=='closing' and s.quiet==all_loci and not s.rival,lambda s:s.phase=='winddown')]
            if cfg['effect_origin']==n:origin.append(('own_pending_completion',lambda s:s.pending,lambda s:not s.pending))
        elif cfg['kind']=='profile':
            whole=lambda s:s.phase=='sealed' and s.seal_ack==all_exec
            origin=[('own_unrelated_step',lambda s:s.step==0 and not s.step_open,lambda s:s.step_open or s.step>0),('own_last_use_step',lambda s:s.step==1 and not s.step_open and (not burn or (s.burned and s.supply==0)),lambda s:s.step_open or s.step>1),('own_step_advance',lambda s:s.step_open and s.step_ack==required,lambda s:not s.step_open),('own_seal',lambda s:s.step==2 and (not burn or s.zero_proof),lambda s:s.phase=='sealed')]
        else:
            whole=lambda s:s.phase=='retired'
            origin=[('own_meta_attestation',lambda s:s.phase=='sealed' and not s.recovery_open and not s.recovery_fence and (cfg['effect_origin']!=n or not s.pending),lambda s:bool(s.attestations&(1<<n))),('own_commit',lambda s:s.attestations==all_loci and not s.recovery_open and not s.pending,lambda s:s.phase=='retired')]
            if cfg['recover']:origin.append(('own_recovery_completion',lambda s:s.recovery_open,lambda s:not s.recovery_open))
            if cfg['effect_origin']==n:origin.append(('own_pending_completion',lambda s:s.pending,lambda s:not s.pending))
        assess(f'progress_action_{actor}',[('whole_action',lambda s:True,whole)]);assess(f'progress_origin_{actor}',origin)
        for leg in range(n):
            b=1<<leg;parts=[]
            if cfg['kind']=='entry':
                parts=[('own_closure_apply',lambda s:s.phase=='closing',lambda s:bool(s.closure_applied&b)),('own_closure_ACK',lambda s:s.phase=='closing',lambda s:bool(s.closure_ack&b)),('own_quiescence',lambda s:s.phase=='closing' and s.closure_ack==all_exec and (leg!=cfg['effect_origin'] or not s.pending),lambda s:bool(s.quiet&b)),('own_winddown_apply',lambda s:s.phase=='winddown',lambda s:bool(s.wd_applied&b)),('own_winddown_ACK',lambda s:s.phase=='winddown',lambda s:bool(s.wd_ack&b))]
                if cfg['rival']=='armed_unused' and leg==cfg['armed_source']:parts.append(('own_F06_proof',lambda s:s.rival,lambda s:s.unused))
            elif cfg['kind']=='profile':
                for step in [0,1]:
                    if required&b:
                        effect=1<<(step*n+leg);parts.append(('own_step_'+str(step),lambda s,step=step:s.step==step and s.step_open,lambda s,effect=effect:bool(s.role_effects&effect)))
                        parts.append(('own_step_ACK_'+str(step),lambda s,step=step:s.step==step and s.step_open,lambda s,step=step:s.step>step or (s.step==step and bool(s.step_ack&b))))
                parts.extend([('own_seal_apply',lambda s:s.phase=='sealed',lambda s:bool(s.seal_applied&b)),('own_seal_ACK',lambda s:s.phase=='sealed',lambda s:bool(s.seal_ack&b))])
                if burn and leg==cfg['collection_leg']:parts.extend([('own_collection',lambda s:s.phase=='winddown',lambda s:s.collected),('own_claim_evidence',lambda s:s.phase=='winddown',lambda s:s.fulfilled)])
                if burn and leg==cfg['supply_origin']:parts.extend([('own_terminal_burn',lambda s:s.phase=='winddown' and s.collected and s.fulfilled,lambda s:s.burned),('own_zero_evidence',lambda s:s.supply==0,lambda s:s.zero_proof)])
            else:parts=[('own_current_attestation',lambda s:s.phase=='sealed' and not s.recovery_open and not s.recovery_fence and (leg!=cfg['effect_origin'] or not s.pending),lambda s:bool(s.attestations&b))]
            if cfg['effect_origin']==leg and cfg['kind'] in ['entry','terminal']:parts.append(('own_pending_completion',lambda s:s.pending,lambda s:not s.pending))
            assess(f'progress_{actor}_{leg}',parts)
    return checks,failures

def initial(args,cfg):
    n=args.legs;all_exec=(1<<n)-1;burn=args.profile=='burn-and-retire';positions=tuple(0 if args.preserve_zero else 1 for _ in range(n));supply=0 if args.preserve_zero else n
    if args.kind=='entry':return State(lrc=args.source,closure_profile=args.profile,positions=positions,source_context=(args.source,args.closed_outcome))
    common=dict(plan=True,notice=True,gas='IN_PROGRESS',activation='WindDownDeny',owner='retirement_action',source_context=(args.source,args.closed_outcome),active='RETIRE_PLUS_OTHER' if args.blocker=='extra_action' else 'RETIRE_ONLY',rival=False,closure_applied=all_exec,closure_ack=all_exec,quiet=(1<<(n+1))-1,wd_applied=all_exec,wd_ack=all_exec,closure_profile=args.profile,positions=positions,supply=1 if burn else supply,recovery_fence=args.blocker=='recovery_fence')
    if args.kind=='profile':return State(phase='winddown',lrc='WIND_DOWN',**common)
    if args.mismatch and not burn:common['positions']=(positions[0]+1,)+positions[1:]
    prior_required=all_exec if args.ack_scope=='all' else 1<<args.supply_origin
    return State(phase='sealed',lrc='WIND_DOWN_SEALED',step=2,role_effects=prior_required|(prior_required<<n),seal_applied=all_exec,seal_ack=all_exec,frozen=all_exec if not burn else 0,pending=not args.recover,recovery_open=args.recover,attestations=(1<<(n+1))-1 if args.recover else 0,supply_witnesses=1<<args.supply_origin if args.recover else 0,**{**common,'supply':0 if burn else supply,'recovery_fence':args.recover or args.blocker=='recovery_fence','active':('RETIRE_PLUS_OTHER_AND_RECOVERY' if args.blocker=='extra_action' else 'RETIRE_AND_RECOVERY') if args.recover else common['active']})

def explore(args,spec):
    cfg={k:v for k,v in vars(args).items() if not k.startswith('r3') and k!='assertion'};n=args.legs;burn=args.profile=='burn-and-retire'
    cfg['start_blocked']=args.plane!='NORMAL' or args.blocker!='none' or args.rival=='ceb_owner' or (args.source=='REQUALIFYING' and args.closed_outcome!='completed')
    route_block=args.restriction in (['holder_send','token_forward'] if args.route=='holder' else ['holder_admin','token_admin']) or (args.d4=='required' and args.restriction=='d4')
    cfg['imposed']=cfg['start_blocked'] if args.kind=='entry' else args.plane!='NORMAL' or args.blocker!='none' or (args.kind=='profile' and (args.restriction=='role_admin' or (burn and (route_block or args.restriction=='supply_decrease')))) or (args.kind=='terminal' and args.mismatch and not burn)
    root=initial(args,cfg)
    if args.r3:root=R3State(**vars(root),r3=r3_seed(root,cfg))
    states=[root];ids={root:0};queue=collections.deque([0]);parent={};depth=[0];reverse=[collections.defaultdict(set),collections.defaultdict(set)];only=set(args.only.split(',')) if args.only else set()
    alphabet=[(op,a,at,subject,t) for op in spec['operations'] for a in [0,1] for at in range(n+1) for subject in range(n+1) for t in spec['tags'] if t not in ['foreignA','foreignB'] or at==args.foreign_leg]
    if args.r3:alphabet+=r3_alphabet(cfg)
    start=time.monotonic();edges=0;expanded=0;attempts=collections.Counter();closed=collections.Counter();violation=None;cut=False
    while queue:
        if time.monotonic()-start>=args.seconds:cut=True;break
        sid=queue.popleft();s=states[sid];done=s.phase=='winddown' and s.wd_ack==(1<<n)-1 if args.kind=='entry' else s.phase=='sealed' and s.seal_ack==(1<<n)-1 if args.kind=='profile' else s.phase=='retired'
        if done:closed[depth[sid]]+=1
        for ev in alphabet:
            op,a,at,subject,t=ev;edges+=1;attempts[t]+=1
            if args.r3:
                actual=r3_step(s,ev,cfg,args);want=r3_expected(s,ev,cfg,args);bad=[]
                if op not in ('r3_variant','r3_cert') and (not only or op in only):
                    if ((actual is not s and actual!=s) if want is None else vars(actual)!=want):bad.append(op)
                bad+=r3_assertions(s,ev,actual,want)
                if args.assertion!='all':bad=[x for x in bad if x==args.assertion]
                if bad:violation=dict(assertion=bad[0],assertions=sorted(set(bad)),sid=sid,event=ev,before=vars(s),actual=vars(actual),expected=vars(s) if want is None else want);break
            else:actual=candidate(s,ev,cfg,args.fault)
            if not args.r3 and (not only or op in only):
                want=expected(s,ev,cfg)
                if ((actual is not s and actual!=s) if want is None else vars(actual)!=want):violation=dict(assertion=op,sid=sid,event=ev,before=vars(s),actual=vars(actual),expected=vars(s) if want is None else want);break
            if actual is s:target=sid
            else:
                if actual not in ids:
                    if len(states)>=args.states:cut=True;break
                    ids[actual]=len(states);states.append(actual);depth.append(depth[sid]+1);parent[ids[actual]]=(sid,ev);queue.append(ids[actual])
                target=ids[actual]
            if t=='valid':reverse[a][target].add(sid)
        if violation or cut:break
        expanded+=1
    checks=[];failures=[]
    if not violation and not cut:
        checks,failures=progress(states,reverse,cfg,only)
        if failures:violation=dict(failures[0])
    trace=[]
    if violation:
        sid=violation.pop('sid')
        while sid:p,ev=parent[sid];trace.append(ev);sid=p
        trace.reverse()
        if 'event' in violation:trace.append(violation['event'])
    if args.r3 and violation:violation.setdefault('assertions',[violation['assertion']])
    return dict(**({'assertions':violation['assertions']} if args.r3 and violation else {}),status='COUNTEREXAMPLE' if violation else 'INCOMPLETE' if cut else 'EXHAUSTED_BLOCKED' if cfg['imposed'] else 'EXHAUSTED',states=len(states),expanded=expanded,edges=edges,frontier=len(queue)+(1 if cut else 0),discovered_depth=max(depth),closed_state_depth=dict(closed),closed_definition='projection obligations only; terminal commit is technical chain state, never legal/SPV closure or runtime acceptance',violation=violation,trace=trace,progress=checks,progress_failures=failures,hostile_attempts=dict(attempts),alphabet=len(alphabet),configuration=cfg,seconds=time.monotonic()-start,represented='one exact retirement, one rival/effect/claim, two prevalidated plan steps, one optional sealed CEB successor; canonical native completion/proof premises only',unrepresented=spec['unrepresented'])

def tables(args,spec,fields,closure):
    rows=[];flags=[]
    def check(name,case,actual,want):
        rows.append(dict(assertion=name,case=case,actual=actual,expected=want));return want is not None and (not args.only or name in args.only.split(',')) and actual!=want
    for profile in ['burn-and-retire','preserve-and-close']:
        for intent_match,lost_holder,unsigned in itertools.product([False,True],repeat=3):
            actual=intent_match and (profile!='burn-and-retire' or lost_holder and unsigned) and (profile!='preserve-and-close' or not unsigned)
            if args.fault=='burn_without_exit':actual=intent_match and (profile!='preserve-and-close' or not unsigned)
            want=intent_match and ((profile=='burn-and-retire' and lost_holder and unsigned) or (profile=='preserve-and-close' and unsigned is False))
            if check('immutable_admission',[profile,intent_match,lost_holder,unsigned],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for manager,source,revoke,bounded,keys,no_capability in itertools.product([False,True],repeat=6):
        actual=manager and source and revoke and bounded and keys and no_capability
        if args.fault=='property_implies_revoke':actual=manager and source and bounded and keys and no_capability
        want=[manager,source,revoke,bounded,keys,no_capability]==[True]*6
        if check('plan_admission',[manager,source,revoke,bounded,keys,no_capability],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for source in ['OPEN','SETUP','SETUP_SEALED','completed_closed','cancelled_closed','ambiguous_closed']:
        for normal,active,current,admin,unowned,converged in itertools.product([False,True],repeat=6):
            actual=normal and active and current and admin and unowned and (source in ['OPEN','SETUP','SETUP_SEALED'] or source=='completed_closed' and converged)
            if args.fault=='absence_is_completed':actual=normal and active and current and admin and unowned
            want=all([normal,active,current,admin,unowned]) and (source in ('OPEN','SETUP','SETUP_SEALED') or (source,converged)==('completed_closed',True))
            if check('retirement_start',[source,normal,active,current,admin,unowned,converged],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for rival in ['proposed','unarmed','armed_unused','irreversible_value','ceb_owner']:
        for pre_wd,closure_applied,quiet,proof in itertools.product([False,True],repeat=4):
            actual=pre_wd and closure_applied and quiet and (rival in ['proposed','unarmed'] or rival=='armed_unused' and proof)
            if args.fault=='cleanup_any_action':actual=pre_wd and closure_applied and quiet
            want=all([pre_wd,closure_applied,quiet]) and (rival in ('proposed','unarmed') or (rival,proof)==('armed_unused',True))
            if check('cleanup_eligibility',[rival,pre_wd,closure_applied,quiet,proof],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    waived=['B3','C1','C3','C4','D1','HOLDER_RECEIVE']
    for route in ['holder','REDEMPTION','PROGRAM_WIND_DOWN']:
        for exact_sink,profile_wd,source_ok,purpose_ok,fence_ok,d4_required,d4_positive in itertools.product([False,True],repeat=7):
            for failed_sink in waived+['D4','other_structural']:
                actual=exact_sink and profile_wd and source_ok and purpose_ok and fence_ok and (not d4_required or d4_positive) and (failed_sink in waived or (failed_sink=='D4' and not d4_required))
                if args.fault=='waive_D4' and failed_sink=='D4':actual=exact_sink and profile_wd and source_ok and purpose_ok and fence_ok
                want=all([exact_sink,profile_wd,source_ok,purpose_ok,fence_ok,not d4_required or d4_positive,(failed_sink in ('B3','C1','C3','C4','D1','HOLDER_RECEIVE')) or (failed_sink=='D4' and d4_required is False)])
                if check('D06_collection',[route,exact_sink,profile_wd,source_ok,purpose_ok,fence_ok,d4_required,d4_positive,failed_sink],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for kind in ['signed_terminal','unsigned_terminal','ordinary']:
        for full,pa,supply,origin,signature,unsigned_flag,restriction_free in itertools.product([False,True],repeat=7):
            actual=kind!='ordinary' and full and pa and supply and origin and restriction_free and (signature if kind=='signed_terminal' else unsigned_flag)
            if args.fault=='unsigned_waives_PA' and kind=='unsigned_terminal':actual=full and supply and origin and restriction_free and unsigned_flag
            want=all([kind in ('signed_terminal','unsigned_terminal'),full,pa,supply,origin,restriction_free,(kind=='signed_terminal' and signature) or (kind=='unsigned_terminal' and unsigned_flag)])
            if check('terminal_decrease',[kind,full,pa,supply,origin,signature,unsigned_flag,restriction_free],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for needed,uses_done,zero in itertools.product([False,True],repeat=3):
        actual=not needed or uses_done and zero
        if args.fault=='index_is_last_use':actual=True
        want=needed is False or (uses_done,zero)==(True,True)
        if check('last_use',[needed,uses_done,zero],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for profile in ['burn-and-retire','preserve-and-close']:
        for common,canonical_zero,pending_effect in itertools.product([False,True],repeat=3):
            actual=common and (profile!='burn-and-retire' or canonical_zero)
            if args.fault=='universal_preseal_drain':actual=actual and not pending_effect
            want=common and (profile=='preserve-and-close' or canonical_zero)
            if check('seal_evidence',[profile,common,canonical_zero,pending_effect],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for profile in ['burn-and-retire','preserve-and-close']:
        for supply_zero,sum_equal,continuous,frozen,current,all_zero,singleton,fence_clear in itertools.product([False,True],repeat=8):
            actual=current and all_zero and singleton and fence_clear and (supply_zero if profile=='burn-and-retire' else sum_equal and continuous and frozen)
            if args.fault=='preserve_requires_zero' and profile=='preserve-and-close':actual=actual and supply_zero
            want=all([current,all_zero,singleton,fence_clear]) and (supply_zero if profile=='burn-and-retire' else all([sum_equal,continuous,frozen]))
            if check('terminal_predicate',[profile,supply_zero,sum_equal,continuous,frozen,current,all_zero,singleton,fence_clear],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for locus in ['origin','other_execution','metachain']:
        actual=locus=='origin'
        if args.fault=='all_own_supply':actual=True
        if check('origin_ownership',[locus],actual,locus=='origin'):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for abort in ['none','before_evidence','before_activation','before_LRC','before_GAS','before_active_set']:
        actual=[abort=='none']*5+[True]
        if args.fault=='evidence_survives_abort':actual[0]=True
        want=[True,True,True,True,True,True] if abort=='none' else [False,False,False,False,False,True]
        if check('atomic_terminal',[abort],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for lrc in ['WIND_DOWN','WIND_DOWN_SEALED','RETIRED']:
        for operation in ['metadata','ordinary_reopen','isolated_helper_lift']:
            actual=False
            if args.fault=='metadata_terminal_exception' and operation=='metadata':actual=True
            if check('metadata_and_resume',[lrc,operation],actual,False):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for policy,matrix,programme,terminal_exception in itertools.product([False,True],repeat=4):
        actual=policy and matrix and programme
        if args.fault=='terminal_defines_ordinary':actual=terminal_exception or actual
        want=(policy,matrix,programme)==(True,True,True)
        if check('ordinary_factor_closure',[policy,matrix,programme,terminal_exception],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for phase in ['start','collection','burn','ordinary_admin','cleanup','seal','attest','commit','committed_receipt','replica_ACK']:
        for plane in ['NORMAL','FAIL_SAFE']:
            for exact_class in [False,True]:
                actual=plane=='NORMAL' or (phase in ['committed_receipt','replica_ACK'] and exact_class)
                if args.fault=='terminal_is_safety' and phase=='commit':actual=True
                want=plane=='NORMAL' or ((phase in ('committed_receipt','replica_ACK'),exact_class)==(True,True))
                if plane=='FAIL_SAFE' and phase in ['cleanup','seal','attest','commit']:flags.append(dict(flag=spec['unspecified']['phase'],case=[phase,exact_class],actual_future_permission=None,expected=None,unclassified_runtime_advance='deny'))
                if check('phase_plane',[phase,plane,exact_class],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for admission in ['UNKNOWN','externally_qualified','rejected']:
        for supply_matches,local_CEB_matches in itertools.product([False,True],repeat=2):
            actual=admission=='externally_qualified'
            if args.fault=='supply_is_header':actual=supply_matches and local_CEB_matches
            want=admission=='externally_qualified'
            if check('header_admission',[admission,supply_matches,local_CEB_matches],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    for operation in ['ordinary_increase','ordinary_decrease','repair_changed_ordinary_meaning','C-N3_closure']:
        for terminal_exception in [False,True]:flags.append(dict(flag=spec['unspecified']['ordinary'],case=[operation,terminal_exception],actual=None,expected=None))
    for dependency in ['revoke_source_reachability','creator_role_removal','step_ACK_SET','claim_fulfilment_provider','unsigned_burn_adapter','continuous_position_reader','header_origin_finality','semantic_retry_funder']:
        flags.append(dict(flag=spec['unspecified']['construction'],case=[dependency],actual=None,expected=None))
    for locus in spec['domain_loci']:
        for tag in ['valid','foreignA','foreignB','zero_domain','missing_domain','wrong_purpose']:
            actual=tag=='valid'
            if args.fault=='domain_omitted' and tag=='foreignA':actual=True
            if check('domain_consumers',[locus,tag],actual,tag=='valid'):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    tokens={'Q-L566':['Own C-N2 / S14','WIND_DOWN','WIND_DOWN_SEALED','RETIRED','no-metadata','G7 alone'],
      'Q-L1329':['REDEMPTION retains PA plus Administrative-Transfer Authority','PROGRAM_WIND_DOWN retains its additional independent scoped approval','GAS/ATES/source debit','purpose evidence notice immutable sink','token/source/fence/D4','receiver predicates only'],
      'Q-L1455':[closure['exact_closure_condition'],'both ordinary directions','disposal restrictions where intended','factor/scope matrix','programme ownership/redemption','Both policy and construction','terminal exception defines no missing ordinary factors'],
      'Q-L1554':['producer','trigger','eligibility','identity','funding','work limits','persistent progress','idempotency','collection decrease revoke plan-step ACK seal recovery attestation','AR-13 OPEN'],
      'Q-L1555':['family instance phase subject target predecessor dependency required set key codec KAT','collection/decrease','closure wind-down plan-step seal','supply-origin/position attestation','CEB refresh','atomic commit','terminal_semantics_hash','G3 OPEN']}
    for binding,words in tokens.items():
        text=fields[binding];controls=[('positive',text,True),('erased','',False),('foreign','Generic G7/F.3 consumer field only.',False)]+[('erase_'+w,text.replace(w,''),False) for w in words]
        for label,body,want in controls:
            actual=all(w in body for w in words)
            if args.fault=='ignore_erasure' and label=='erased':actual=True
            if check('first_consumers',[binding,label],actual,want):return dict(status='COUNTEREXAMPLE',case=rows[-1])
    return dict(status='CHECKED_CASES',counts=dict(collections.Counter(r['assertion'] for r in rows)),rows=rows,unspecified=flags,limitations='conditional decoded inputs/fields only; native header/accounting/role/producer/G3/C-N3 construction remains OPEN')

def main():
    p=argparse.ArgumentParser();p.add_argument('--spec',required=True);p.add_argument('--fields',required=True);p.add_argument('--closure',required=True);p.add_argument('--mode',choices=['graph','tables','r3certs','r3d4'],default='graph')
    p.add_argument('--kind',choices=['entry','profile','terminal'],default='entry');p.add_argument('--profile',choices=['burn-and-retire','preserve-and-close'],default='burn-and-retire');p.add_argument('--construction',choices=['conditional']);p.add_argument('--header-admission',choices=['conditional']);p.add_argument('--tracking',choices=['continuous-from-setup'])
    p.add_argument('--legs',type=int,choices=[1,2,3],default=1);p.add_argument('--foreign-leg',type=int,default=0);p.add_argument('--effect-origin',type=int,default=0);p.add_argument('--supply-origin',type=int,default=0);p.add_argument('--collection-leg',type=int,default=0);p.add_argument('--armed-source',type=int,default=0)
    p.add_argument('--rival',choices=['proposed','unarmed','armed_unused','irreversible_value','ceb_owner'],default='proposed');p.add_argument('--source',choices=['OPEN','SETUP','SETUP_SEALED','REQUALIFYING'],default='OPEN');p.add_argument('--closed-outcome',choices=['completed','cancelled','ambiguous','forward_only'],default='completed')
    p.add_argument('--route',choices=['holder','administrative_redemption','administrative_wind_down'],default='holder');p.add_argument('--burn-kind',choices=['signed','unsigned'],default='unsigned');p.add_argument('--d4',choices=['required','absent'],default='required');p.add_argument('--ack-scope',choices=['all','origin'],default='all')
    p.add_argument('--plane',choices=['NORMAL','FAIL_SAFE'],default='NORMAL');p.add_argument('--restriction',choices=['none','holder_send','holder_admin','token_forward','token_admin','sink_receive','supply_decrease','role_admin','d4'],default='none')
    p.add_argument('--blocker',choices=['none','source_hash','current_CEB','prepared_owner','recovery_fence','extra_action','pending_setup','header','authority'],default='none');p.add_argument('--recover',action='store_true');p.add_argument('--preserve-zero',action='store_true');p.add_argument('--mismatch',action='store_true')
    p.add_argument('--seconds',type=float,default=120);p.add_argument('--states',type=int,default=250000);p.add_argument('--fault',default='none');p.add_argument('--only',default='')
    p.add_argument('--r3',action='store_true');p.add_argument('--r3-cases');p.add_argument('--assertion',default='all');p.add_argument('--r3-d4-recovery',choices=['available','none'],default='available');args=p.parse_args()
    if (args.r3 or args.mode in ('r3certs','r3d4')) and not args.r3_cases:p.error('--r3-cases required')
    if args.r3_cases:R3_CASES.update(r3_load_cases(args.r3_cases))
    if args.assertion!='all' and not (args.r3 or args.mode=='r3d4'):p.error('--assertion selects r3 assertions only')
    if args.mode=='r3d4' and (args.kind!='profile' or args.profile!='burn-and-retire' or args.d4!='required' or args.restriction!='none' or args.plane!='NORMAL' or args.blocker!='none'):p.error('r3d4 needs the unblocked burn-and-retire profile projection with D4 required and no static restriction')
    if not 0<=args.foreign_leg<=args.legs or not 0<=args.effect_origin<=args.legs or any(not 0<=v<args.legs for v in [args.supply_origin,args.collection_leg,args.armed_source]):p.error('locus outside configured own set')
    if args.recover and args.kind!='terminal':p.error('recovery snapshot belongs to terminal projection')
    if args.mismatch and (args.kind!='terminal' or args.profile!='preserve-and-close'):p.error('quantity mismatch belongs to preserve terminal negative fixture')
    imposed=args.blocker!='none' or args.plane!='NORMAL' or (args.kind=='entry' and (args.rival=='ceb_owner' or (args.source=='REQUALIFYING' and args.closed_outcome!='completed'))) or args.mismatch or (args.kind=='profile' and args.restriction not in ['none','sink_receive'])
    cap=900 if args.mode=='graph' and args.legs==3 and args.fault=='none' and not imposed else 120
    if not 0<args.seconds<=cap or not 0<args.states<=250000:p.error('owner cap exceeded')
    if args.mode in ('graph','r3d4') and (args.construction!='conditional' or args.header_admission!='conditional'):p.error('explicit external construction/header premises required; no native default')
    if args.mode=='graph' and args.profile=='preserve-and-close' and not args.tracking:p.error('explicit continuous preserve tracking premise required; no retirement reconstruction')
    spec=json.loads(Path(args.spec).read_text());fields=json.loads(Path(args.fields).read_text());closure=json.loads(Path(args.closure).read_text())
    if args.mode=='r3certs':r=r3_certificate_table(R3_CASES,args.fault)
    elif args.mode=='r3d4':r=r3_d4_explore(args,spec)
    else:r=explore(args,spec) if args.mode=='graph' else tables(args,spec,fields,closure)
    r.update(arguments=vars(args),checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),spec_sha256=hashlib.sha256(Path(args.spec).read_bytes()).hexdigest(),fields_sha256=hashlib.sha256(Path(args.fields).read_bytes()).hexdigest(),closure_requirement_sha256=hashlib.sha256(Path(args.closure).read_bytes()).hexdigest(),bounds=spec['bounds'])
    if args.r3_cases:r['r3_cases_sha256']=hashlib.sha256(Path(args.r3_cases).read_bytes()).hexdigest()
    print(json.dumps(r,sort_keys=True,ensure_ascii=False));return 1 if r['status']=='COUNTEREXAMPLE' else 2 if r['status']=='INCOMPLETE' else 0
if __name__=='__main__':raise SystemExit(main())
