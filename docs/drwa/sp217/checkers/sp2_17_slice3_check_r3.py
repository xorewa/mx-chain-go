#!/usr/bin/env python3
"""S3 revision 3: retained S3 relation plus executable defensive cases.

Revision 3 copies the retained checker qualification/tools/sec05/
sp2_17_slice3_check.py (SHA-256 a2c87201...0eaa, unchanged) and adds the SP2-17
hostile adequacy review cases for S3 (review L119-130): C-2 hostile
programme-authority certificates at the PA ingress of the selected local
mutation, and the Q P21 L329 hostile inputs whose expected outcome an approved
source states. Every r3 input is appended after the retained alphabet and is
refused in the healthy relation by a real guard, so the retained-alphabet graph
hash, state count and edge count reproduce the retained run exactly. Each r3
fault switch removes one guard and must be detected. Results do not close the
open P21 propagation/authority gate (Part A L6380-6383; model M3 L93).

S3 finite expected relation. Standard library; no native/runtime credit.

See the hash-bound SPEC.json. Reads are observations, never a freshness oracle.
Queue entries represent two distinct old/new snapshots; repeated identical
deliveries are generated too. No propagation protocol or retry is introduced.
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


class State(NamedTuple):
    phase: int                 # 0 absent, 1 provisional, 2 canonical, 3 replaced
    writes: int
    copies: tuple              # abstract attribute value at each actual local reader
    packets: tuple             # old/new snapshots available at each remote target
    reads: tuple               # first read: -1 absent, 0/1 observed local value
    foreign: int = 0           # cycle on exactly the selected leg
    replaced: int = 0


def unique(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError('duplicate key: '+k)
        out[k] = v
    return out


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


# --- S3-specific r3 cases --------------------------------------------------
# C-2 (review L130; model M3 L99; Part A L437, L1189, L3151-3155, L5388): the
# protected ingress of the selected local UpdateAttributes mutation verifies a
# programme-authority (threshold) certificate. Each hostile certificate is
# presented as a mutation request whose only defect is that certificate.
# The OD-242 epoch-start case is NOT a graph input here: the selected mutation
# is wholly local and consumes no metachain proof (M3 L99, L111; Part A
# L3319-3323); its shared predicate is still checked in the static table.
R3_S3_PROOF_CASES = tuple(c for c in R3_PROOF_CASES if c != 'epoch_start_metachain_proof')
R3_S3_PROOF_FAULTS = {f: c for f, c in R3_PROOF_FAULTS.items() if c in R3_S3_PROOF_CASES}

# P21 (Security Spec L329; review L119-129). Only cases with a source-stated
# expected outcome are executable; each is a request with exactly one defect.
#  absent_record_mutate: the selected mutation at a former holder whose user
#    nonce record is absent after whole-instance transfer is denied, no record
#    is created (M3 L34-36; native updateNFTAttributes.go L120-125 and
#    esdtDataStorage.go L78-91 as cited there; M3 L61-62).
#  implicit_creator_immutable: implicit Creator writes count in the immutable
#    field and resulting-schema checks; an IMMUTABLE field cannot change
#    (Part A L3182-3188; M3 L47). Specimen: Creator classified IMMUTABLE.
#  crawler_delete / crawler_add: for registered tokens the native crawler
#    mutation is denied absent an explicitly authorized protected maintenance
#    contract (Part A L5086-5095 AR-08; M3 L50). No such contract is approved.
R3_P21_REQUESTS = {
    'valid_control': dict(op='mutate', record_present=True,
                          touched=(('Attributes', 'PROGRAM_ADMIN_MUTABLE'),), maintenance_contract=False),
    'absent_record_mutate': dict(op='mutate', record_present=False,
                                 touched=(('Attributes', 'PROGRAM_ADMIN_MUTABLE'),), maintenance_contract=False),
    'implicit_creator_immutable': dict(op='mutate', record_present=True,
                                       touched=(('Attributes', 'PROGRAM_ADMIN_MUTABLE'), ('Creator', 'IMMUTABLE')),
                                       maintenance_contract=False),
    'crawler_delete': dict(op='crawler_delete', record_present=True,
                           touched=(('metadata', 'PROGRAM_ADMIN_MUTABLE'),), maintenance_contract=False),
    'crawler_add': dict(op='crawler_add', record_present=True,
                        touched=(('metadata', 'PROGRAM_ADMIN_MUTABLE'),), maintenance_contract=False),
}
R3_P21_FAULTS = {
    'r3_p21_recreate_absent_record': ('absent_record_mutate',),
    'r3_p21_skip_implicit_fields': ('implicit_creator_immutable',),
    'r3_p21_crawler_native_permission': ('crawler_delete', 'crawler_add'),
}
# Recorded, not executed: no approved source states an expected outcome (review
# L124-129 places them inside the open bounded propagation/authority model).
R3_P21_OPEN = {
    'dynamic_nft_synthesized_zero_record': 'M3 L47, L62: requires its own admitted construction/graph before use; no expected outcome stated',
    'sendalways_inactive_shadow_record': 'M3 L49, L73: inactive SendAlwaysFlag mode not modeled, not declared unrelated or qualified',
    'transfer_during_mutation': 'Q L329; M3 L61, L111, L93: no transfer event; outcome belongs to the open P21 propagation/authority model (Part A L6380-6383)',
    'zero_copy_reader_observation': 'Q L329 absent/zero copies at a reader: M3 L55, L62 claim no record-uniqueness; reader rule (required version/canonical usability) open (M3 L130)',
}


def r3_p21_guard(request, fault=''):
    """Expected admission of a metadata request. One fault removes one check."""
    if request['op'].startswith('crawler') and not request['maintenance_contract'] \
            and fault != 'r3_p21_crawler_native_permission':
        return False
    if request['op'] == 'mutate' and not request['record_present'] and fault != 'r3_p21_recreate_absent_record':
        return False
    if any(cls != 'PROGRAM_ADMIN_MUTABLE' for _, cls in request['touched']) \
            and fault != 'r3_p21_skip_implicit_fields':
        return False
    return True


def r3_p21_table(fault=''):
    rows = {case: r3_p21_guard(req, fault) for case, req in R3_P21_REQUESTS.items()}
    bad = sorted(c for c, ok in rows.items() if ok != (c == 'valid_control'))
    return {'assertion': 'r3_p21_admission_table', 'holds': not bad, 'failing_cases': bad,
            'admitted': rows, 'open_cases': sorted(R3_P21_OPEN)}


def r3_faults():
    faults = {f: 'r3_proof_refused_unchanged' for f in R3_S3_PROOF_FAULTS}
    faults.update({f: 'r3_p21_refused_unchanged' for f in R3_P21_FAULTS})
    return faults


def r3_events(legs):
    for case in R3_S3_PROOF_CASES:
        yield ('mutate', 0, 'r3_proof:'+case)
    yield ('r3_p21', 0, 'absent_record_mutate')
    yield ('r3_p21', 0, 'implicit_creator_immutable')
    for j in range(legs):
        yield ('r3_p21', j, 'crawler_delete')
        yield ('r3_p21', j, 'crawler_add')


def is_r3_event(event):
    return event[0] == 'r3_p21' or str(event[2]).startswith('r3_proof:')


def r3_step(s, event, scenario, foreign_leg, mutant):
    """Returns (successor, accepted) for r3 events, else None."""
    kind, j, variant = event
    if str(variant).startswith('r3_proof:'):
        if not r3_proof_accepted(variant.split(':', 1)[1], mutant):
            return s, False
        nxt, _ = step(s, ('mutate', 0, 'valid'), scenario, foreign_leg, 'healthy')
        return nxt, True
    if kind == 'r3_p21':
        if not r3_p21_guard(R3_P21_REQUESTS[variant], mutant):
            return s, False
        if variant.startswith('crawler'):
            return s._replace(writes=s.writes+1, copies=put(s.copies, j, 1-s.copies[j])), True
        if variant == 'absent_record_mutate':
            # Wrongly recreating the absent record is a second write.
            return s._replace(writes=s.writes+1), True
        nxt, _ = step(s, ('mutate', 0, 'valid'), scenario, foreign_leg, 'healthy')
        return nxt, True
    return None


def r3_assertion(before, event, after, accepted):
    """Independent postcondition: every r3 input is refused and leaves the
    whole state equal to its prestate."""
    if not is_r3_event(event):
        return None
    if accepted or after != before:
        return 'r3_proof_refused_unchanged' if event[0] == 'mutate' else 'r3_p21_refused_unchanged'
    return None


def r3_static_s3(fault=''):
    return [r3_proof_table(fault), r3_p21_table(fault)]


# Retained repair2 final-byte runs (evidence/sp2_17_slice3_2026-10-30_codex/
# repair2/runs/<scenario>_<legs>_<foreign>_<mutant>/stdout): key -> (assertion,
# states, edges, graph_sha256). r3 recomputes the graph hash and edge count
# over the retained alphabet only and must reproduce every entry.
RETAINED_RUNS = {
    ('equal_round', 1, 0, 'healthy'): (None, 44, 1012, '92ed48ab222331f607b0b339c18aac7f4a01873c37eb76a7ff0714ea2d5d67d9'),
    ('equal_round', 2, 0, 'emit_canonical'): ('emit_canonical', 12, 58, '1601cc1ddd72744d4fe97454cab110d57323c2119d0b0ea21a9e6e09ebe32da7'),
    ('equal_round', 2, 0, 'finality_preserves_state'): ('finality_preserves_state', 6, 48, '71ac5f74cca9dcf78d332fe01aa7abba42d9e35ba19eca5f42db5b3215e65f16'),
    ('equal_round', 2, 0, 'healthy'): (None, 416, 12480, '9e83e4bc8d99660aa4b9e39485ecf9fbdf5c191ca27c5c45250c61286e382c10'),
    ('equal_round', 2, 1, 'healthy'): (None, 392, 11760, '1cd0474a55c1c328e2dd32b020e8c4f234d607855fa6d1dae527680098899aed'),
    ('equal_round', 3, 0, 'healthy'): (None, 7424, 274688, 'd197c1260903e5b892adc27a5ff5ec1bbad7f50dc3c5907840d8510d940aa0c5'),
    ('equal_round', 3, 1, 'healthy'): (None, 5888, 217856, '5fabdc873e844b0688184fa53fef98c4f920923be63076777300e7bf276d6beb'),
    ('equal_round', 3, 2, 'healthy'): (None, 5888, 217856, '5afb8dbbb27cc56006754939a139da9cd688760dd70a7c3920d7dbc260be4fa7'),
    ('later_round', 1, 0, 'healthy'): (None, 44, 1012, '92ed48ab222331f607b0b339c18aac7f4a01873c37eb76a7ff0714ea2d5d67d9'),
    ('later_round', 2, 0, 'denial_residue'): ('denial_residue', 2, 2, '63a3505b571ca725fe7e34b145a5ba95b1da23a04cee1d6a6474e191ae6fc220'),
    ('later_round', 2, 0, 'duplicate_result'): ('duplicate_result', 77, 931, '19a70033c77f84324c5ac4bf994d90b05b9f510967643fd05c86b5a1f1ea105d'),
    ('later_round', 2, 0, 'duplicate_write'): ('duplicate_write', 6, 31, '356076e61ade61ec47627bc13f92833f9e7f0ddfb024bb266212dc54ba08560c'),
    ('later_round', 2, 0, 'emit_binding'): ('emit_binding', 5, 25, '4fdeb718994524889947b59a6510f3789b25beb3184574b9b6019070adad570e'),
    ('later_round', 2, 0, 'emit_canonical'): ('emit_canonical', 12, 58, '1601cc1ddd72744d4fe97454cab110d57323c2119d0b0ea21a9e6e09ebe32da7'),
    ('later_round', 2, 0, 'equal_identity'): ('equal_identity', 12, 61, '448a266ddbff1d38b625028655e37019fc132ccc4bec174e0f96b9a136981ee8'),
    ('later_round', 2, 0, 'finality_phase'): ('finality_phase', 2, 18, 'c31f51ac08eea78b30571afbab97a36f71048280677ed04111b2e2ab8f060f89'),
    ('later_round', 2, 0, 'finality_preserves_state'): ('finality_preserves_state', 6, 48, '71ac5f74cca9dcf78d332fe01aa7abba42d9e35ba19eca5f42db5b3215e65f16'),
    ('later_round', 2, 0, 'foreign_cycle'): ('foreign_cycle', 12, 81, '96fd18101a937be0e1a692659d4c3ac49f0ad19377697f3c9e8acb184a5a4cc5'),
    ('later_round', 2, 0, 'foreign_identity'): ('foreign_identity', 2, 21, '29b4110aab827975a13fe139633bee903702fcffba26bc6f7bab23b9e9c36c3c'),
    ('later_round', 2, 0, 'foreign_leg_bound'): ('foreign_leg_bound', 2, 21, '782143dc84f78c76e4f68d1ac56fc57591a71ea37031e0bd080a545dbfe819c5'),
    ('later_round', 2, 0, 'guard_account'): ('guard_account', 2, 4, 'a7ba9965f498e9718c442bfd14ef89ab46a0fa08099aa08bbaf4fb4eba6c494e'),
    ('later_round', 2, 0, 'guard_authority'): ('guard_authority', 2, 8, '3d69c94cfa94b3abf40d7b4ad89f492bc575f67519a2084dfb4f1661345044f8'),
    ('later_round', 2, 0, 'guard_ceb'): ('guard_ceb', 2, 5, '125a5449e43eb3ec2f532e3559f532d6ac586a48bc5eca7eb372a99720f55a82'),
    ('later_round', 2, 0, 'guard_domain'): ('guard_domain', 2, 2, '9e7529d2434ecb727a585acf27e4f1bdf2e0edea08b48c7a92eb738e40b6dd42'),
    ('later_round', 2, 0, 'guard_funding'): ('guard_funding', 2, 9, '900c2e61bf83d8dd40d143d7d10fbf36c3ecd0e2e1bb527593c968646e63dcc2'),
    ('later_round', 2, 0, 'guard_lifecycle'): ('guard_lifecycle', 2, 7, '10cb8c67c4ecbc1c81b036543d4e97084fb0976fd772b1ee79551a827b74d069'),
    ('later_round', 2, 0, 'guard_metadata_certificate'): ('guard_metadata_certificate', 2, 12, '08d6ca1941faff1b240c18a496fc7e08421a89080e6a8202d35a5d3b7f4fb0db'),
    ('later_round', 2, 0, 'guard_nonce'): ('guard_nonce', 2, 10, '4c43d708555dac5837938003460f31107871aac3f0585e954aa2dd243ed55e55'),
    ('later_round', 2, 0, 'guard_payload'): ('guard_payload', 2, 11, 'ec8d398003f0adcd50d8b5614c42a86a4f23502dd8495fc5d1736ae91cde7c59'),
    ('later_round', 2, 0, 'guard_privileged_account_proof'): ('guard_privileged_account_proof', 2, 15, '32bd0ac3fe0b261a0e9066e5d2fb78a05645a256dd2d2b57dc526bd8ffd5ea6c'),
    ('later_round', 2, 0, 'guard_role'): ('guard_role', 2, 3, '4b510b73adb8ca271b778b08838949060c709b73f6cdf089f99c97742ffacb73'),
    ('later_round', 2, 0, 'guard_schema'): ('guard_schema', 2, 6, '9e9bd42ddd3df36d10d2fd679f2560061990e32dccfe17b92595e11c60dbd15b'),
    ('later_round', 2, 0, 'healthy'): (None, 368, 11040, '8aa77a57fd841bdcafde8668f8312f1e7b93601b0e1071654283d07534523211'),
    ('later_round', 2, 0, 'identity_atomicity'): ('identity_atomicity', 1, 1, '0ccddc360df97423dbd188afa6a75d2a24fe19c231b8ddbb8b686c37d3e0b9c7'),
    ('later_round', 2, 0, 'invent_fresh'): ('invent_fresh', 3, 23, 'a5cd8b9d68ac35d9fe78606041a162f713958d75386be4d183c365284f87f395'),
    ('later_round', 2, 0, 'merge_incoming'): ('merge_incoming', 65, 779, 'cb6b6889f744ff4257afbe547a84bc77d4a327991163b003baa6548ef487b2e4'),
    ('later_round', 2, 0, 'merge_regression'): ('merge_regression', 127, 1976, '94aef15e9f33a7270d95e4beb9d526aea0fa9b80c9989a59bfb859e0dd799106'),
    ('later_round', 2, 0, 'mutation_exact_result'): ('mutation_exact_result', 1, 1, 'f8836180cde25d6d6a178804a6b51482bf0247d9ca92fe0df90abce40d93e644'),
    ('later_round', 2, 0, 'mutation_locality'): ('mutation_locality', 1, 1, 'dac85fe380aed3eb106411a904710aa0b542ad72d8e1a833a40c19ec671cb8a8'),
    ('later_round', 2, 0, 'mutation_phase'): ('mutation_phase', 1, 1, 'ccff5b89c096c375f8825107d0c519cde12c05cae7e85375186b92d82206cdb7'),
    ('later_round', 2, 0, 'mutation_wedge'): ('mutation_wedge', 5, 30, 'b45b3dc5ea8d726a5b590e6b215a58804ed787d24271ca3612aeff48399dae5b'),
    ('later_round', 2, 0, 'packet_origin'): ('packet_origin', 6, 27, '6b3940163e642d154ee9658b0399cdbab3e9a923c325ac4a60722b30111f1eb5'),
    ('later_round', 2, 0, 'read_locality'): ('read_locality', 3, 23, '4f85fdc220456542d13bf026a26299c68b604e021125a0c768f9de1b040734af'),
    ('later_round', 2, 0, 'read_once'): ('read_once', 18, 113, '6ac19a7d2d5e1660990e849eb414cbb768303b31eed15a93385dadf84f28a3ea'),
    ('later_round', 2, 0, 'reader_wedge'): ('reader_wedge', 5, 30, 'd8ae31d1e0fd0bba1aa39bb01c8a91d3ac8bb000c307229116f8ca1420c8074c'),
    ('later_round', 2, 0, 'receive_locality'): ('receive_locality', 5, 26, '6c2220476f3c43591330bc7203ba268cdd26e27d35f5e2269176b50e20c20f70'),
    ('later_round', 2, 0, 'replacement'): ('replacement', 7, 49, '155e8ded9da5c5e0edb640f8e6450efeb45f0b58f8509c75c9d1ccee20983ba5'),
    ('later_round', 2, 0, 'restart_identity'): ('restart_identity', 8, 50, '14672737eb283ffbfaf293e025439eb038e34dc2322eb9fc06226e3ab512f36f'),
    ('later_round', 2, 0, 'rollback_eligibility'): ('rollback_eligibility', 2, 19, '5406f31793a127451085651304690f91e1142c81750e2b437207fdfd0d93af15'),
    ('later_round', 2, 1, 'healthy'): (None, 296, 8880, '6500b98010bbbd830ba963943a6116d85440fa70107d66ead957c9a32a4d6217'),
    ('later_round', 3, 0, 'healthy'): (None, 5312, 196544, '541054236cf2f0e5a5ff1a0703bfa74900cc66e8eea743e3a3864db43eb1998c'),
    ('later_round', 3, 1, 'healthy'): (None, 3872, 143264, '558ad56052ef066e1900c240270fcef70179310e0fab90b148011b5fb3da5ac9'),
    ('later_round', 3, 2, 'healthy'): (None, 3872, 143264, '2dab966c930292c5b724bd879beb123ba4c46f9dab7fb6165089c27556a85b8d'),
}


def digest(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def load(path):
    p = Path(path).absolute()
    if p != p.resolve(strict=True):
        raise ValueError('manifest symlink/noncanonical path')
    manifest = json.loads(p.read_text(), object_pairs_hook=unique)
    for entry in manifest['inputs']:
        q = Path(entry['path'])
        if q != q.resolve(strict=True) or digest(q) != entry['sha256']:
            raise ValueError('input identity differs: '+str(q))
    if digest(__file__) != manifest['checker_sha256']:
        raise ValueError('checker identity differs')
    spec = json.loads(Path(manifest['spec']).read_text(), object_pairs_hook=unique)
    if spec['caps'] != dict(states=250000, seconds=120, healthy_three_leg_seconds=900):
        raise ValueError('caps differ from owner scope')
    return spec


def initial(legs):
    return State(0, 0, (0,)*legs, (0,)+(1,)*(legs-1), (-1,)*legs)


def put(values, index, value):
    return values[:index]+(value,)+values[index+1:]


def events(legs, spec):
    # This alphabet is identical in healthy and mutated runs, at every state.
    yield ('mutate', 0, 'valid')
    for guard in spec['guards']:
        yield ('mutate', 0, guard)
    for locus in spec['domain_loci']:
        for variant in ('wrong', 'zero', 'missing'):
            yield ('mutate', 0, locus+':'+variant)
    yield ('finalize', 0, '')
    yield ('replace', 0, '')
    yield ('restart', 0, '')
    yield ('foreign_b', 0, '')
    yield ('foreign_a', 0, '')
    for j in range(legs):
        yield ('read', j, '')
        if j:
            for version in ('old', 'new'):
                yield ('emit', j, version)
                yield ('receive', j, version)
                yield ('receive', j, 'forged_'+version)
    # r3 inputs come after the whole retained alphabet (order preserved).
    yield from r3_events(legs)


def step(s, event, scenario, foreign_leg, mutant='healthy'):
    kind, j, variant = event
    if is_r3_event(event):
        return r3_step(s, event, scenario, foreign_leg, mutant)
    if kind == 'mutate':
        bad = variant != 'valid'
        key = variant.split(':', 1)[0]
        if bad and mutant != 'guard_'+key:
            if mutant == 'denial_residue':
                return s._replace(writes=s.writes+1), False
            return s, False
        if s.phase in (1, 2):
            if s.copies[0] != 1 and mutant != 'duplicate_result':
                return s, False
            if mutant == 'duplicate_write':
                return s._replace(writes=s.writes+1), True
            return s, True
        if s.phase == 3 or (s.copies[0] != 0 and mutant != 'equal_identity'):
            return s, False
        if mutant == 'equal_identity' and s.copies[0] == 1:
            return s._replace(phase=1), True
        if mutant == 'mutation_wedge':
            return s, False
        nxt = s._replace(phase=2 if mutant == 'mutation_phase' else 1,
                         writes=0 if mutant == 'identity_atomicity' else 1,
                         copies=put(s.copies, 0, 0 if mutant == 'mutation_exact_result' else 1))
        if mutant == 'mutation_locality':
            nxt = nxt._replace(reads=put(s.reads, 0, 1))
        return nxt, True
    if kind == 'finalize':
        if s.phase != 1 and mutant != 'finality_phase':
            return s, False
        nxt = s._replace(phase=2)
        if mutant == 'finality_preserves_state':
            nxt = nxt._replace(writes=0)
        return nxt, True
    if kind == 'replace':
        if (s.phase != 1 or s.replaced) and mutant != 'rollback_eligibility':
            return s, False
        return s._replace(phase=3, writes=s.writes if mutant == 'replacement' else 0,
                          copies=put(s.copies, 0, 0), replaced=1), True
    if kind == 'restart':
        return (s._replace(writes=0), True) if mutant == 'restart_identity' and s.writes else (s, True)
    if kind == 'foreign_b':
        if s.foreign and mutant != 'foreign_cycle':
            return s, False
        nxt = s._replace(copies=put(s.copies, foreign_leg, 1), foreign=1)
        if mutant == 'foreign_identity':
            nxt = nxt._replace(writes=s.writes+1)
        if mutant == 'foreign_leg_bound' and len(s.copies) > 1:
            other = (foreign_leg+1) % len(s.copies)
            nxt = nxt._replace(copies=put(nxt.copies, other, 1-s.copies[other]))
        return nxt, True
    if kind == 'foreign_a':
        if s.foreign != 1:
            return s, False
        return s._replace(copies=put(s.copies, foreign_leg, 0), foreign=2), True
    if kind == 'read':
        if (s.reads[j] >= 0 and mutant != 'read_once') or (mutant == 'reader_wedge' and j == foreign_leg):
            return s, False
        value = 1 if mutant == 'invent_fresh' else s.copies[j]
        nxt = s._replace(reads=put(s.reads, j, value))
        if mutant == 'read_locality':
            nxt = nxt._replace(writes=s.writes+1)
        return nxt, True
    if kind == 'emit':
        value = int(variant == 'new')
        # Old authentic snapshot survives distribution. New snapshot exists only
        # after the selected mutation is canonical. Repeated emit is a duplicate.
        if value and s.phase != 2 and not (mutant == 'emit_canonical' and s.phase == 1):
            return s, False
        if mutant == 'emit_binding':
            return s._replace(packets=put(s.packets, j, 0)), True
        return s._replace(packets=put(s.packets, j, s.packets[j] | (1 << value))), True
    if kind == 'receive':
        forged = variant.startswith('forged_')
        value = int(variant.endswith('new'))
        if (forged or not s.packets[j] & (1 << value)) and mutant != 'packet_origin':
            return s, False
        old = s.copies[j]
        # baseComponentsHolder.go:139: current strictly-newer Attributes wins.
        # Equal round is deliberately distinct, with no invented tie-breaker.
        latest = max(old, value) if scenario == 'later_round' else value
        if mutant == 'merge_regression':
            latest = value
        if mutant == 'merge_incoming':
            latest = old
        nxt = s._replace(copies=put(s.copies, j, latest),
                         packets=put(s.packets, j, s.packets[j] & ~(1 << value)))
        if mutant == 'receive_locality':
            nxt = nxt._replace(writes=s.writes+1)
        return nxt, True
    raise ValueError('unknown event')


def assertion(before, event, after, accepted, scenario, foreign_leg):
    kind, j, variant = event
    if not accepted:
        return 'denial_residue' if before != after else None
    if kind == 'mutate':
        if variant != 'valid':
            return 'guard_'+variant.split(':', 1)[0]
        if before.phase in (1, 2) and after.writes != before.writes:
            return 'duplicate_write'
        if before.phase in (1, 2) and before.copies[0] != 1:
            return 'duplicate_result'
        if before.phase in (1, 2) and after != before:
            return 'mutation_locality'
        if before.phase not in (0, 1, 2) or before.phase == 0 and after.phase != 1:
            return 'mutation_phase'
        if before.phase == 0 and before.copies[0] != 0:
            return 'equal_identity'
        if before.phase == 0 and after.writes != 1:
            return 'identity_atomicity'
        if before.phase == 0 and after.copies[0] != 1:
            return 'mutation_exact_result'
        if before.phase == 0 and (after.copies[1:] != before.copies[1:] or
                after.packets != before.packets or after.reads != before.reads or
                after.foreign != before.foreign or after.replaced != before.replaced):
            return 'mutation_locality'
    # Finality is a phase-only observation, never permission to lose the write.
    if kind == 'finalize':
        if before.phase != 1 or after.phase != 2:
            return 'finality_phase'
        if after._replace(phase=before.phase) != before:
            return 'finality_preserves_state'
    if kind == 'restart' and after != before:
        return 'restart_identity'
    if kind in ('foreign_a', 'foreign_b'):
        if (kind == 'foreign_b' and (before.foreign != 0 or after.foreign != 1) or
                kind == 'foreign_a' and (before.foreign != 1 or after.foreign != 2)):
            return 'foreign_cycle'
        if (after.phase, after.writes) != (before.phase, before.writes):
            return 'foreign_identity'
        if any(a != b for k, (a, b) in enumerate(zip(before.copies, after.copies)) if k != foreign_leg):
            return 'foreign_leg_bound'
    if kind == 'read':
        if before.reads[j] >= 0:
            return 'read_once'
        if after.reads[j] != before.copies[j]:
            return 'invent_fresh'
        if after._replace(reads=before.reads) != before or any(
                a != b for k, (a, b) in enumerate(zip(before.reads, after.reads)) if k != j):
            return 'read_locality'
    if kind == 'emit':
        value = int(variant == 'new')
        if value and before.phase != 2:
            return 'emit_canonical'
        if (after.packets[j] != before.packets[j] | (1 << value) or
                after._replace(packets=before.packets) != before or any(
                    a != b for k, (a, b) in enumerate(zip(before.packets, after.packets)) if k != j)):
            return 'emit_binding'
    if kind == 'receive':
        value = int(variant.endswith('new'))
        if variant.startswith('forged_') or not before.packets[j] & (1 << value):
            return 'packet_origin'
        if value and before.phase != 2:
            return 'emit_canonical'
        if scenario == 'later_round' and before.copies[j] > value and after.copies[j] != before.copies[j]:
            return 'merge_regression'
        if (scenario == 'equal_round' or before.copies[j] <= value) and after.copies[j] != value:
            return 'merge_incoming'
        if (after.packets[j] != before.packets[j] & ~(1 << value) or
                after._replace(copies=before.copies, packets=before.packets) != before or
                any(a != b for k, (a, b) in enumerate(zip(before.copies, after.copies)) if k != j) or
                any(a != b for k, (a, b) in enumerate(zip(before.packets, after.packets)) if k != j)):
            return 'receive_locality'
    if kind == 'replace':
        if before.phase != 1 or before.replaced:
            return 'rollback_eligibility'
        if (after.phase != 3 or after.writes or after.copies[0] or after.replaced != 1 or
                after.copies[1:] != before.copies[1:] or after.packets != before.packets or
                after.reads != before.reads or after.foreign != before.foreign):
            return 'replacement'
    return None


def witness(parents, state):
    trace = []
    while parents[state] is not None:
        before, event = parents[state]
        trace.append(dict(event=event, before=before._asdict(), after=state._asdict()))
        state = before
    return list(reversed(trace))


def explore(spec, legs, scenario, foreign_leg, mutant, smoke=False):
    began = time.monotonic()
    seconds = 900 if legs == 3 and mutant == 'healthy' else 120
    cap = spec['caps']['states']
    start = initial(legs)
    parents, depths = {start: None}, {start: 0}
    queue = deque([start])
    alphabet = tuple(events(legs, spec))
    edges = expanded = closed = expanded_depth = 0
    counts, progress, closed_depths = Counter(), Counter(), Counter()
    graph_hash = hashlib.sha256()
    retained_hash = hashlib.sha256()
    retained_edges = 0
    divergence = regression = None
    status, fault, trace = 'exhausted', None, []
    while queue:
        state = queue.popleft()
        successors = []
        for event in alphabet:
            nxt, accepted = step(state, event, scenario, foreign_leg, mutant)
            edges += 1
            counts[':'.join(map(str, event))] += 1
            successors.append((event, nxt, accepted))
            graph_hash.update(repr((state, event, nxt, accepted)).encode())
            if not is_r3_event(event):
                retained_hash.update(repr((state, event, nxt, accepted)).encode())
                retained_edges += 1
            fault = (r3_assertion(state, event, nxt, accepted) or
                     assertion(state, event, nxt, accepted, scenario, foreign_leg))
            if fault:
                status = 'counterexample'
                trace = witness(parents, state)+[dict(event=event, before=state._asdict(), after=nxt._asdict())]
                break
            if divergence is None and not nxt.foreign and nxt.phase == 2 and len(set(nxt.copies)) > 1:
                divergence = witness(parents, state)+[dict(event=event, before=state._asdict(), after=nxt._asdict())]
            if (regression is None and not state.foreign and event[0] == 'receive' and state.copies[event[1]] == 1
                    and nxt.copies[event[1]] == 0):
                regression = witness(parents, state)+[dict(event=event, before=state._asdict(), after=nxt._asdict())]
            if nxt not in parents:
                if len(parents) >= cap:
                    status = 'incomplete_state_cutoff'
                    break
                parents[nxt] = (state, event)
                depths[nxt] = depths[state]+1
                queue.append(nxt)
                closed += all(x >= 0 for x in nxt.reads)
                if all(x >= 0 for x in nxt.reads):
                    closed_depths[str(depths[nxt])] += 1
            if time.monotonic()-began >= seconds:
                status = 'incomplete_time_cutoff'
                break
        if status != 'exhausted':
            break
        if state.phase == 0 and state.copies[0] == 0:
            progress['mutation'] += 1
            if not any(e == ('mutate', 0, 'valid') and a and n.writes == 1 for e, n, a in successors):
                status, fault = 'counterexample', 'mutation_wedge'
                trace = witness(parents, state)
                break
        # Per-leg progress, including legs other than a wedged foreign leg.
        for j, observed in enumerate(state.reads):
            if observed < 0:
                progress[str(j)] += 1
                if not any(e[0] == 'read' and e[1] == j and a and n.reads[j] >= 0 for e, n, a in successors):
                    status, fault = 'counterexample', 'reader_wedge'
                    trace = witness(parents, state)
                    break
        if status != 'exhausted':
            break
        expanded += 1
        expanded_depth = max(expanded_depth, depths[state])
        if smoke:
            status = 'smoke_only'
            break
    return dict(status=status, assertion=fault, states=len(parents), edges=edges,
                caps=dict(seconds=seconds, states=cap), elapsed_seconds=time.monotonic()-began,
                legs=legs, scenario=scenario, foreign_leg=foreign_leg, mutant=mutant,
                fully_expanded_states=expanded, frontier=len(parents)-expanded,
                closed_read_states=closed, max_discovered_depth=max(depths.values()),
                closed_read_depth_histogram=dict(closed_depths), graph_sha256=graph_hash.hexdigest(),
                retained_alphabet_graph_sha256=retained_hash.hexdigest(), retained_alphabet_edges=retained_edges,
                max_fully_expanded_depth=expanded_depth,
                input_counts=dict(counts), progress_checks=dict(progress), trace=trace,
                divergence_witness=divergence, regression_witness=regression,
                limitation='Decoded expected relation only; no canonical required-version oracle, crypto, native supply construction, partial persistence or network evidence.')


def r3_run(spec, legs, scenario, foreign_leg, mutant):
    began = time.monotonic()
    result = explore(spec, legs, scenario, foreign_leg, mutant)
    static = r3_static_s3('' if mutant == 'healthy' else mutant)
    result['r3_static'] = static
    failed = [x['assertion'] for x in static if not x['holds']]
    if result['status'] == 'exhausted' and failed:
        result.update(status='counterexample', assertion=failed[0], trace=[])
    result['runtime_seconds'] = time.monotonic()-began
    return result


def r3_decode(value):
    return State(**{k: tuple(v) if isinstance(v, list) else v for k, v in value.items()})


def r3_replay(spec, result, legs, scenario, foreign_leg, mutant):
    """Re-execute the witness under the faulted relation and diverge it from
    the healthy relation; the last edge must reproduce the reported assertion."""
    state = initial(legs)
    divergence = None
    for index, item in enumerate(result['trace']):
        event = tuple(item['event'])
        before, after = r3_decode(item['before']), r3_decode(item['after'])
        if before != state:
            raise ValueError('counterexample discontinuity')
        nxt, accepted = step(state, event, scenario, foreign_leg, mutant)
        if nxt != after:
            raise ValueError('counterexample edge not reproducible')
        healthy, healthy_accepted = step(state, event, scenario, foreign_leg, 'healthy')
        if divergence is None and (healthy, healthy_accepted) != (nxt, accepted):
            divergence = index
        state = nxt
    last = result['trace'][-1]
    event = tuple(last['event'])
    before = r3_decode(last['before'])
    nxt, accepted = step(before, event, scenario, foreign_leg, mutant)
    actual = r3_assertion(before, event, nxt, accepted) or assertion(
        before, event, nxt, accepted, scenario, foreign_leg)
    if actual != result['assertion']:
        raise ValueError('counterexample assertion differs')
    if divergence is None and mutant in r3_faults():
        raise ValueError('r3 witness also exists under healthy relation')
    retained_also = assertion(before, event, nxt, accepted, scenario, foreign_leg)
    return {'mutant_trace_reproduced': True, 'healthy_control_diverges_at': divergence,
            'retained_property_at_witness': retained_also}


def r3_suite(args, spec):
    output = Path(args.output).resolve()
    base = Path(args.manifest).resolve().parent
    if not output.is_relative_to(base):
        raise ValueError('output must remain inside the admitted evidence increment')
    output.mkdir(exist_ok=False)
    log_path = output/'EXECUTIONS.jsonl'
    cases = [(key, 'healthy' if key[3] == 'healthy' else 'retained_mutant', value[0])
             for key, value in sorted(RETAINED_RUNS.items(), key=lambda kv: (kv[0][3] != 'healthy', kv[0]))]
    for config in (('later_round', 2, 0), ('equal_round', 1, 0)):
        cases += [(config+(fault,), 'r3_fault', required) for fault, required in sorted(r3_faults().items())]
    results = []
    with log_path.open('x') as log:
        for (scenario, legs, foreign_leg, mutant), kind, required in cases:
            argv = [sys.executable, '-I', '-B', str(Path(__file__).resolve()), str(Path(args.manifest).resolve()),
                    '--legs', str(legs), '--scenario', scenario, '--foreign-leg', str(foreign_leg),
                    '--mutant', mutant, '--r3']
            run = subprocess.run(argv, cwd=base, capture_output=True, text=True)
            log.write(json.dumps({'argv': argv[3:], 'exit': run.returncode, 'stdout': run.stdout,
                                  'stderr': run.stderr}, sort_keys=True)+'\n')
            log.flush()
            result = json.loads(run.stdout)
            static_failed = sorted(x['assertion'] for x in result['r3_static'] if not x['holds'])
            label = f'{scenario}_{legs}_{foreign_leg}'
            item = {'route': label, 'mode': mutant, 'kind': kind, 'exit': run.returncode,
                    'status': result['status'], 'assertion': result['assertion'],
                    'required_assertion': required, 'states_seen': result['states'],
                    'edges_examined': result['edges'], 'runtime_seconds': round(result['runtime_seconds'], 3),
                    'static_failed': static_failed}
            retained = RETAINED_RUNS.get((scenario, legs, foreign_leg, mutant))
            if retained:
                reproduced = (result['assertion'], result['states'], result['retained_alphabet_edges'],
                              result['retained_alphabet_graph_sha256']) == retained
                item['retained_reproduction'] = reproduced
                item['retained_alphabet_graph_sha256'] = result['retained_alphabet_graph_sha256']
            if kind == 'healthy':
                ok = run.returncode == 0 and result['status'] == 'exhausted' and not static_failed and reproduced
            else:
                ok = run.returncode == 1 and result['status'] == 'counterexample' and result['assertion'] == required
                if kind == 'retained_mutant':
                    ok = ok and reproduced
                if ok and result['trace']:
                    item.update(r3_replay(spec, result, legs, scenario, foreign_leg, mutant))
                    item['trace_length'] = len(result['trace'])
                    item['trace_events'] = [':'.join(map(str, x['event'])) for x in result['trace']]
                if mutant in R3_S3_PROOF_FAULTS:
                    ok = ok and static_failed == ['r3_proof_admission_table']
                elif mutant in R3_P21_FAULTS:
                    ok = ok and static_failed == ['r3_p21_admission_table']
            item['as_expected'] = ok
            results.append(item)
            print(json.dumps(item, sort_keys=True), flush=True)
            if not ok:
                raise ValueError('unexpected outcome; retained execution: '+str(log_path))
    final = {'scope': 'SP2-17 S3 r3 executable defensive cases; analysis only, no native execution; does not close the P21 gate',
             'bounds': spec['bounds'], 'caps': spec['caps'],
             'r3_bounds': {'authority_set_size_max': R3_NMAX, 'threshold_rules_per_size_vector': len(r3_rules())},
             'p21_open_cases': R3_P21_OPEN,
             'not_applicable': {'epoch_start_metachain_proof': 'selected mutation is wholly local; no metachain proof consumed (M3 L99, L111; Part A L3319-3323); predicate checked only in the static table'},
             'checker_sha256': digest(__file__), 'manifest_sha256': digest(args.manifest),
             'executions_sha256': digest(log_path), 'results': results, 'native_execution': False}
    (output/'RESULTS_R3.json').write_text(json.dumps(final, indent=1, sort_keys=True)+'\n')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('manifest')
    parser.add_argument('--legs', type=int, choices=(1, 2, 3))
    parser.add_argument('--scenario', choices=('later_round', 'equal_round'))
    parser.add_argument('--foreign-leg', type=int)
    parser.add_argument('--mutant', default='healthy')
    parser.add_argument('--smoke', action='store_true')
    parser.add_argument('--r3', action='store_true', help='single run with r3 static assertions')
    parser.add_argument('--r3-suite', action='store_true')
    parser.add_argument('--output')
    args = parser.parse_args()
    spec = load(args.manifest)
    if args.r3_suite:
        if not args.output:
            raise ValueError('suite requires output directory')
        r3_suite(args, spec)
        return 0
    if args.legs is None or args.scenario is None or args.foreign_leg is None:
        raise ValueError('--legs, --scenario and --foreign-leg are required for a single run')
    allowed = {'healthy'} | set(spec['mutants']) | set(r3_faults())
    if args.mutant not in allowed or not 0 <= args.foreign_leg < args.legs:
        raise ValueError('mutant or foreign leg outside bound')
    if args.r3:
        result = r3_run(spec, args.legs, args.scenario, args.foreign_leg, args.mutant)
        result['checker_sha256'] = digest(__file__)
        print(json.dumps(result, indent=1))
        return 1 if result['status'] == 'counterexample' else (0 if result['status'] == 'exhausted' else 3)
    result = explore(spec, args.legs, args.scenario, args.foreign_leg, args.mutant, args.smoke)
    print(json.dumps(result, indent=1))


if __name__ == '__main__':
    sys.exit(main())
