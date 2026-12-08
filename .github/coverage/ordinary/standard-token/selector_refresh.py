"""Prepare an unapplied r47 successor; no historical lock or CI input is rewritten.

The coordinator supplies an explicitly accepted review bundle for the exact
target head, including predecessor and complete-set digests. Each receipt binds
the path, old/new bytes, introducing ancestor commit, reviewing lane and exact
evidence bytes. These are consistency checks, not proof of reviewer identity.
Generation refuses incomplete, stale, or unsealed reviews. Output is a draft
directory outside the checkout; publication and CI activation are separate.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import attribution
import producer
import report

HERE = Path(__file__).resolve().parent
OLD_SELECTOR_SUBJECT = '532971d0f25c18a2153141368dcd57fccb3b15f4'
OLD_CENSUS_SUBJECT = 'f34a5b076b0f749b46cc1d9036c53f20aa8b6fca'
REVIEW_SUBJECT = '55ee78f88bc80465584969c2ae6b72d7dc4dd77c'
ADDRESS_REVIEW = '8b840410d1fb7ffa5dae2bbe7dacacc4ab10c9db'
R38_ROUND1 = 'a21756e722f09916e64eebcfe5095ea47d5e2132'
R38_ROUND2 = 'f6b55bddbfc347d578ed2b75f58c0a88fc362eb8'
R38_UPSTREAM = '5123176d1fa9237e52df2680d4e8bbcdc3ceb11a'
R38_MANIFEST = 'f_lanes/r38-api-byte-identity-3files-20261208/round2/SHA256SUMS'
INTEGRATION = 'claude_a_return_20261206/INTEGRATE_L1L2.txt'
GOLDEN_REVIEWS = {
    'api/groups/blockGroup.go': ('TestQualSP218OrdinaryBlockRouteByteIdentity',
                                 'api/groups/qual_sp218_block_transaction_wire_test.go'),
    'api/groups/transactionGroup.go': ('TestQualSP218OrdinaryTransactionRouteByteIdentity',
                                       'api/groups/qual_sp218_block_transaction_wire_test.go'),
    'node/external/transactionAPI/apiTransactionResults.go': ('TestQualSP218OrdinaryNativeResultWireIdentity',
                                                            'node/external/transactionAPI/qual_sp218_result_wire_test.go'),
}
GOLDEN_FIXTURE_DIRS = {
    'api/groups/testdata/sp218-upstream-5123176d1f': 'goldens/groups',
    'node/external/transactionAPI/testdata/sp218-upstream-5123176d1f': 'goldens/transactionAPI',
}
GOLDEN_PROOF_MEMBERS = {
    'GOLDEN_SHA256SUMS', 'focused.log', 'source-and-copy.log', 'upstream-generator.log',
    'normal.log', 'race.log', 'vet.log', 'mutants.log', 'R165-byte-mutant.log',
    'generator_qual_sp218_block_transaction_wire_test.go',
    'generator_qual_sp218_result_wire_test.go', 'ordinary_wire_mutants.py',
}
VERSION = 'r47'
SELECTOR_HASH = 'c60fc58b48c78bd341e994babcab46f395fc2121d993777d5d2afdaf9d592dee'


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git(root, *args):
    return subprocess.check_output(['git', *args], cwd=root)


def exact_subject(root, subject):
    require(re.fullmatch(r'[a-f0-9]{40}', subject) is not None and
            git(root, 'rev-parse', 'HEAD').decode().strip() == subject,
            'exact_head_required')


def source(root, name, tracked=None):
    path = root / name
    require(not Path(name).is_absolute() and '..' not in Path(name).parts and
            path.is_file() and not path.is_symlink() and
            path.resolve().is_relative_to(root.resolve()), 'invalid_source_path:' + name)
    raw = path.read_bytes()
    if tracked is None:
        tracked = producer.git_blobs(root)
    require(tracked.get(name) == producer.blob(raw), 'source_not_in_subject:' + name)
    return raw


def fixture(root):
    ordinary = root / '.github/coverage/ordinary'
    sel = (ordinary / 'node-direct-race/selectors-r46.json').read_bytes()
    cen = (ordinary / 'node-direct-r25.json').read_bytes()
    require(sha(sel) == SELECTOR_HASH and sha(cen) == attribution.NODE_CENSUS,
            'predecessor_lock_mismatch')
    return json.loads(sel), json.loads(cen)


def changes(root, selector, census):
    old_census = {}
    for fn in census['functions']:
        name, digest = fn['source'], fn['source_sha256']
        require(old_census.setdefault(name, digest) == digest, 'inconsistent_census_source')
    require(set(old_census) <= set(selector['files']), 'unbound_census_source')
    rows = {}
    tracked = producer.git_blobs(root)
    for name, old in sorted(selector['files'].items()):
        now = sha(source(root, name, tracked))
        historical = old_census.get(name)
        if now == old and historical in (None, now):
            continue
        require(sha(git(root, 'show', OLD_SELECTOR_SUBJECT + ':' + name)) == old,
                'historical_selector_mismatch:' + name)
        if historical:
            require(sha(git(root, 'show', OLD_CENSUS_SUBJECT + ':' + name)) == historical,
                    'historical_census_mismatch:' + name)
        start = OLD_CENSUS_SUBJECT if historical and historical != old else OLD_SELECTOR_SUBJECT
        commits = git(root, 'log', '--first-parent', '--reverse', '--format=%H',
                      start + '..HEAD', '--', name).decode().splitlines()
        require(bool(commits), 'introducing_commit_missing:' + name)
        rows[name] = {'old_digest': old, 'old_census_digest': historical,
                      'new_digest': now, 'introducing_commits': commits}
    return rows


def evidence_bytes(evidence_root, name):
    file = evidence_root / name
    require(not Path(name).is_absolute() and '..' not in Path(name).parts and
            file.is_file() and not file.is_symlink() and
            file.resolve().is_relative_to(evidence_root.resolve()),
            'review_evidence_missing:' + name)
    return file.read_bytes()


def sealed_evidence(evidence_root, name):
    raw = evidence_bytes(evidence_root, name)
    file = evidence_root / name
    checksums = [p for p in (file.parent / 'SHA256SUMS', file.parent / 'SUMS') if p.is_file()]
    require(len(checksums) == 1, 'review_checksum_manifest_missing:' + name)
    entries = [row.split(maxsplit=1) for row in checksums[0].read_text().splitlines() if row.strip()]
    recorded = [h for h, n in entries if n.lstrip('*').removeprefix('./') == file.name]
    require(recorded == [sha(raw)], 'review_evidence_digest_mismatch:' + name)
    return raw


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def review_set_sha256(reviews):
    # Canonical UTF-8 JSON array; each tuple has the exact primary review-file SHA.
    return sha(canonical([[name, r['old_digest'], r['new_digest'],
                           r['introducing_commit'], r['evidence_sha256']]
                          for name, r in sorted(reviews.items())]))


def receipt_set_sha256(reviews):
    # Also bind all supplemental receipts, reviewer names and classification rows.
    return sha(canonical(reviews))


def require_commit_bytes(root, name, row, commit):
    require(isinstance(commit, str) and re.fullmatch(r'[a-f0-9]{40}', commit) is not None,
            'review_introducing_commit_missing:' + name)
    ancestry = subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                              cwd=root, capture_output=True)
    require(ancestry.returncode == 0, 'review_introducing_commit_not_ancestor:' + name)
    require(commit in row['introducing_commits'], 'review_introducing_commit_not_in_change_set:' + name)
    require(sha(git(root, 'show', commit + ':' + name)) == row['new_digest'],
            'review_introducing_commit_source_mismatch:' + name)


def bound_evidence(evidence_root, name, digest, sealed=True):
    raw = sealed_evidence(evidence_root, name) if sealed else evidence_bytes(evidence_root, name)
    require(digest == sha(raw), 'review_receipt_evidence_digest_mismatch:' + name)
    return raw


def manifest_entries(evidence_root, manifest, raw):
    """Check each byte named by a bound checksum manifest; reject duplicate paths."""
    result = {}
    folder = Path(manifest).parent
    for line in raw.decode().splitlines():
        match = re.fullmatch(r'([a-f0-9]{64})  (.+)', line)
        require(match is not None, 'invalid_review_manifest_entry')
        digest, name = match.groups()
        name = name.removeprefix('./')
        path = Path(name)
        require(not path.is_absolute() and '..' not in path.parts and path.as_posix() == name
                and name not in result, 'duplicate_or_invalid_review_manifest_path')
        require(sha(evidence_bytes(evidence_root, (folder / path).as_posix())) == digest,
                'review_manifest_member_digest_mismatch:' + name)
        result[name] = digest
    require(bool(result), 'empty_review_manifest')
    return result


def golden_acceptance(log, integration):
    lines = log.decode().splitlines()
    first, last = integration['round2_line'], integration['r57_line']
    require(type(first) is int and type(last) is int and 1 <= first < last <= len(lines),
            'golden_acceptance_lines_invalid')
    produced, checked = lines[first-1], lines[last-1]
    require(produced.startswith('[2026-12-08 09:46 IST] R38 API byte identity round 2')
            and all(t in produced for t in ('f6b55bddbf', 'a21756e722', '77 golden files',
                                            'round2 SHA256SUMS OK', '11/11 hunks mapped',
                                            '6 storage/decode error cases', 'production 0')),
            'golden_round2_disposition_missing')
    require(checked.startswith('[2026-12-08 09:52 IST] R57 recheck of f6b55bddbf')
            and all(t in checked for t in ('ACCEPT for all three files (4/4, 4/4, 3/3 hunks)',
                                          '77/77 goldens regenerated independently',
                                          '5123176d1f', 'byte-identical (51 HTTP, 26 native)')),
            'golden_independent_acceptance_missing')


def verify_tracked_goldens(root, goldens):
    # Enumerate the complete fixed fixture directories in the reviewed Git tree.
    # Hash regular blob objects directly: neither the index nor working-tree
    # fixture bytes supply the reference.
    tracked = {}
    entries = git(root, 'ls-tree', '-r', '-z', R38_ROUND2, '--', *GOLDEN_FIXTURE_DIRS)
    for entry in entries.split(b'\0'):
        if not entry:
            continue
        metadata, path = entry.split(b'\t', 1)
        mode, kind, oid = metadata.decode().split()
        path = path.decode()
        require(mode in ('100644', '100755') and kind == 'blob' and path.endswith('.golden'),
                'invalid_tracked_golden:' + path)
        parent, leaf = path.rsplit('/', 1)
        require(parent in GOLDEN_FIXTURE_DIRS, 'unexpected_tracked_golden_path:' + path)
        external = GOLDEN_FIXTURE_DIRS[parent] + '/' + leaf
        tracked[external] = sha(git(root, 'cat-file', 'blob', oid))
    require(set(goldens) == set(tracked), 'golden_tracked_roster_mismatch')
    require(all(goldens[p] == digest for p, digest in tracked.items()),
            'golden_tracked_digest_mismatch')


def verify_test_passes(lines, expected):
    # Go -v emits a terminal result for each root and its subtests. A package
    # success or a subtest success alone cannot substitute for the root PASS.
    passes = []
    for line in lines:
        outcome = re.match(r'^\s*--- (PASS|FAIL|SKIP): (\S+)', line)
        if outcome:
            status, name = outcome.groups()
            require(status == 'PASS', 'review_test_nonpass:' + name)
            root = name.split('/', 1)[0]
            require(root in expected, 'review_unexpected_test:' + name)
            if root == name:
                require(re.fullmatch(r'\s*--- PASS: ' + re.escape(name) + r' \(\d+(?:\.\d+)?s\)\s*', line)
                        is not None, 'review_invalid_pass_line:' + name)
                passes.append(root)
        started = re.match(r'^\s*=== RUN\s+(\S+)', line)
        if started:
            name = started.group(1)
            require(name.split('/', 1)[0] in expected, 'review_unexpected_test:' + name)
    require(sorted(passes) == sorted(expected), 'review_test_pass_set_mismatch')


def verify_golden_identity(root, evidence_root, name, review, raw, receipts):
    require(name in GOLDEN_REVIEWS and review['evidence'] == R38_MANIFEST and
            review['subject'] == R38_ROUND2 and review['previous_review_subject'] == R38_ROUND1 and
            review['upstream_subject'] == R38_UPSTREAM and review['reviewing_lane'] == 'R38 + R57',
            'golden_review_identity_mismatch:' + name)
    require(git(root, 'rev-parse', R38_ROUND2 + '^').decode().strip() == R38_ROUND1,
            'golden_review_parent_mismatch')
    test, test_source = GOLDEN_REVIEWS[name]
    require((review.get('test'), review.get('test_source')) == (test, test_source),
            'golden_test_binding_mismatch:' + name)
    test_bytes = git(root, 'show', R38_ROUND2 + ':' + test_source).decode()
    require(re.search(r'^func ' + re.escape(test) + r'\(', test_bytes, re.M) is not None,
            'review_test_declaration_missing:' + name)
    members = manifest_entries(evidence_root, R38_MANIFEST, raw)
    require(GOLDEN_PROOF_MEMBERS <= set(members), 'golden_proof_members_missing')
    folder = Path(R38_MANIFEST).parent
    def receipt(name):
        return bound_evidence(evidence_root, (folder / name).as_posix(), members[name], sealed=False)
    golden_manifest = (folder / 'GOLDEN_SHA256SUMS').as_posix()
    goldens = manifest_entries(evidence_root, golden_manifest, receipt('GOLDEN_SHA256SUMS'))
    require(goldens == {p: d for p, d in members.items() if p.endswith('.golden')}
            and len(goldens) == 77 and
            sum(p.startswith('goldens/groups/') for p in goldens) == 51 and
            sum(p.startswith('goldens/transactionAPI/') for p in goldens) == 26 and
            any(Path(p).name.startswith(test + '_') for p in goldens),
            'golden_census_mismatch')
    require(set(members) == GOLDEN_PROOF_MEMBERS | set(goldens),
            'golden_proof_member_set_mismatch')
    verify_tracked_goldens(root, goldens)
    focused = receipt('focused.log').decode().splitlines()
    selectors = re.findall(r" -run ['\"]([^'\"]+)['\"]", focused[0])
    require(len(selectors) == 1 and selectors[0].startswith('^') and selectors[0].endswith('$')
            and re.fullmatch(selectors[0], test) is not None and focused[-1] == 'exit=0'
            and any(line.startswith('ok') and 'github.com/multiversx/mx-chain-go/' + str(Path(name).parent) in line for line in focused)
            and not any('FAIL' in line for line in focused), 'golden_test_receipt_failed')
    verify_test_passes(focused, {declared for declared, _ in GOLDEN_REVIEWS.values()})
    copied = receipt('source-and-copy.log').decode()
    generated = receipt('upstream-generator.log').decode()
    require(R38_UPSTREAM in copied and '77 identical' in copied and R38_UPSTREAM in generated
            and generated.splitlines()[-1] == 'exit=0', 'golden_upstream_receipt_failed')
    integration = review['integration']
    require(integration.get('evidence') == INTEGRATION, 'golden_integration_receipt_missing')
    golden_acceptance(receipts[INTEGRATION], integration)


def unsealed_review_paths(review):
    # Coordinator's append-only integration log and the checksum manifest itself
    # are explicitly bound by the coordinator bundle, not by self-checksums.
    paths = set()
    if 'reclassification' in review:
        paths.add(INTEGRATION)
    if review.get('kind') == 'golden_identity':
        paths.update((R38_MANIFEST, INTEGRATION))
    return paths


def supplemental_paths(review):
    paths = []
    if review.get('kind') == 'test':
        paths.append(review['basis'])
        if review.get('command') or review.get('exit'):
            paths.extend([review['command'], review['exit']])
    if review.get('kind') == 'golden_identity':
        paths.append(review['integration']['evidence'])
    if 'reclassification' in review:
        require(isinstance(review['reclassification'], dict), 'invalid_reclassification_receipt')
        paths.append(review['reclassification']['evidence'])
    require(len(paths) == len(set(paths)), 'duplicate_supplemental_review_evidence')
    return paths


def verify_review(root, evidence_root, name, row, review):
    require(isinstance(review, dict), 'missing_review:' + name)
    require(review.get('disposition') == 'accepted', 'unaccepted_review:' + name)
    require(name not in GOLDEN_REVIEWS or review.get('kind') == 'golden_identity',
            'golden_round2_review_required:' + name)
    require('reclassification' not in review or name == 'state/accountsDB.go',
            'unexpected_reclassification_receipt:' + name)
    require(review.get('predecessor_selector_sha256') == SELECTOR_HASH,
            'review_predecessor_mismatch:' + name)
    require(review.get('old_digest') == row['old_digest'], 'review_old_digest_mismatch:' + name)
    require(review.get('new_digest') == row['new_digest'], 'review_new_digest_mismatch:' + name)
    require('old_census_digest' in review and review['old_census_digest'] == row['old_census_digest'],
            'review_old_census_digest_mismatch:' + name)
    lane = review.get('reviewing_lane')
    require(isinstance(lane, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 _+-]{0,79}', lane) is not None,
            'reviewing_lane_missing:' + name)
    require_commit_bytes(root, name, row, review.get('introducing_commit'))
    subject = review.get('subject', '')
    require(re.fullmatch(r'[a-f0-9]{40}', subject) is not None, 'review_subject_missing:' + name)
    require(sha(git(root, 'show', subject + ':' + name)) == row['new_digest'],
            'review_source_changed:' + name)
    evidence = review['evidence']
    unsealed = unsealed_review_paths(review)
    raw = bound_evidence(evidence_root, evidence, review.get('evidence_sha256'),
                         sealed=not (review.get('kind') == 'golden_identity' and evidence == R38_MANIFEST))
    paths = supplemental_paths(review)
    supplemental = review.get('supplemental_evidence_sha256', {})
    require(isinstance(supplemental, dict) and set(paths) == set(supplemental),
            'review_supplemental_evidence_set_mismatch:' + name)
    receipts = {path: bound_evidence(evidence_root, path, supplemental[path],
                                   sealed=path not in unsealed)
                for path in paths}
    if name == 'state/accountsDB.go':
        reclassification = review.get('reclassification', {})
        require(reclassification.get('evidence') == 'claude_a_return_20261206/INTEGRATE_L1L2.txt',
                'accounts_db_reclassification_missing')
        log = receipts[reclassification['evidence']].decode().splitlines()
        first, last = reclassification['lines']
        require(type(first) is int and type(last) is int and 1 <= first <= last <= len(log),
                'accounts_db_reclassification_invalid')
        excerpt = log[first-1:last]
        require(excerpt[0].startswith('[2026-12-08 09:24 IST] SP2-21 precondition latch: RECLASSIFIED — NOT A DEFECT')
                and any('Q3 "conditionally acceptable fail-closed behaviour"' in line for line in excerpt)
                and any('no production change' in line for line in excerpt),
                'accounts_db_reclassification_invalid')
    lines = raw.decode().splitlines()
    if review.get('kind') == 'golden_identity':
        verify_golden_identity(root, evidence_root, name, review, raw, receipts)
    elif review.get('kind') == 'classification':
        actual = [(i, line.split('\t')) for i, line in enumerate(lines, 1)
                  if line.startswith(name + '\t')]
        require(bool(actual) and review.get('rows') == [i for i, _ in actual] and
                all(len(parts) == 5 and parts[2] in ('A', 'B', 'C') and parts[3] and parts[4]
                    for _, parts in actual), 'incomplete_or_unresolved_classification:' + name)
    elif review.get('kind') == 'test':
        test = review.get('test', '')
        require(re.fullmatch(r'Test[A-Za-z0-9_]+', test) is not None and
                any(re.match(r'^\s*--- PASS: ' + re.escape(test) + r'(?:/| \()', line) for line in lines) and
                not any('--- FAIL:' in line for line in lines),
                'review_test_not_passed:' + name)
        verify_test_passes(lines, {test})
        basis = receipts[review['basis']].decode()
        if review.get('command') and review.get('exit'):
            command = receipts[review['command']].decode()
            exit_status = receipts[review['exit']].decode().strip()
            require('^' + test + '$' in command and exit_status == '0' and
                    'PASS' in lines and name in basis and subject in basis,
                    'test_review_binding_mismatch:' + name)
        else:
            # Some lanes seal command, output and exit code in one receipt.
            # The test must be in the reviewed subject and in the same package.
            test_source = review['test_source']
            require(Path(test_source).parent == Path(name).parent and test_source.endswith('_test.go') and
                    subject in basis and test_source in basis, 'test_review_binding_mismatch:' + name)
            test_bytes = git(root, 'show', subject + ':' + test_source).decode()
            require(re.search(r'^func ' + re.escape(test) + r'\(', test_bytes, re.M) is not None,
                    'review_test_declaration_missing:' + name)
            selectors = re.findall(r" -run ['\"]([^'\"]+)['\"]", lines[0])
            exits = [line for line in lines if line.startswith('exit=')]
            require(len(selectors) == 1 and selectors[0].startswith('^') and selectors[0].endswith('$') and
                    re.fullmatch(selectors[0], test) is not None and exits and
                    all(line == 'exit=0' for line in exits), 'test_review_binding_mismatch:' + name)
    else:
        raise ValueError('unknown_review_kind:' + name)
    return copy.deepcopy(review)


def validate_reviews(root, evidence_root, rows, bundle, subject):
    exact_subject(root, subject)
    require(isinstance(bundle, dict), 'review_bundle_missing')
    require(bundle.get('subject') == subject, 'review_bundle_subject_mismatch')
    require(bundle.get('predecessor_selector_sha256') == SELECTOR_HASH, 'review_bundle_predecessor_mismatch')
    reviews = bundle.get('reviews')
    require(isinstance(reviews, dict), 'review_bundle_missing')
    require(set(reviews) <= set(rows), 'unexpected_review')
    missing = set(rows) - set(reviews)
    require(not missing, 'missing_review:' + ','.join(sorted(missing)))
    accepted = {name: verify_review(root, evidence_root, name, row, reviews[name])
                for name, row in rows.items()}
    require(bundle.get('review_set_sha256') == review_set_sha256(accepted), 'review_set_digest_mismatch')
    require(bundle.get('receipt_set_sha256') == receipt_set_sha256(accepted), 'receipt_set_digest_mismatch')
    return accepted


def review_candidates(root, evidence_root, rows):
    """Known review receipts at round 29; pending items never auto-accepted."""
    output = {}
    for name in rows:
        for group, lane in (('G1', 'R17'), ('g2', 'Q14'), ('G3', 'Rev17'), ('G4', 'R50')):
            rel = 'f_lanes/ordinary-class-' + group + '-20261208/CLASSIFICATION.tsv'
            path = evidence_root / rel
            if not path.is_file():
                continue
            matches = [i for i, line in enumerate(path.read_text().splitlines(), 1)
                       if line.startswith(name + '\t')]
            if matches:
                output[name] = dict(disposition='proposed', subject=REVIEW_SUBJECT, reviewing_lane=lane,
                                    evidence=rel, kind='classification', rows=matches)
                if name == 'state/accountsDB.go':
                    integration = 'claude_a_return_20261206/INTEGRATE_L1L2.txt'
                    file = evidence_root / integration
                    log = file.read_text().splitlines() if file.is_file() else []
                    marker = '[2026-12-08 09:24 IST] SP2-21 precondition latch: RECLASSIFIED — NOT A DEFECT'
                    found = [i for i, line in enumerate(log, 1) if line.startswith(marker)]
                    if len(found) == 1:
                        output[name]['reclassification'] = {'evidence': integration, 'lines': [found[0], found[0]+4]}
                    else:
                        output[name]['disposition'] = 'pending'
        if name == 'api/groups/addressGroup.go':
            output[name] = dict(disposition='proposed', subject=ADDRESS_REVIEW, kind='test', reviewing_lane='R38',
                                evidence='f_lanes/r38-sp218-api-byte-identity-20261208/focused.log',
                                test='TestQualSP218OrdinaryAPIByteIdentity',
                                command='f_lanes/r38-sp218-api-byte-identity-20261208/focused.command',
                                exit='f_lanes/r38-sp218-api-byte-identity-20261208/focused.exit',
                                basis='f_lanes/r38-sp218-api-byte-identity-20261208/identity.log')
        if name in GOLDEN_REVIEWS:
            test, test_source = GOLDEN_REVIEWS[name]
            file = evidence_root / INTEGRATION
            log = file.read_text().splitlines() if file.is_file() else []
            produced = [i for i, line in enumerate(log, 1)
                        if line.startswith('[2026-12-08 09:46 IST] R38 API byte identity round 2')]
            checked = [i for i, line in enumerate(log, 1)
                       if line.startswith('[2026-12-08 09:52 IST] R57 recheck of f6b55bddbf')]
            integration = {'evidence': INTEGRATION}
            if len(produced) == len(checked) == 1:
                integration.update(round2_line=produced[0], r57_line=checked[0])
            output[name] = dict(disposition='proposed' if len(produced) == len(checked) == 1 else 'pending',
                                reviewing_lane='R38 + R57', subject=R38_ROUND2,
                                previous_review_subject=R38_ROUND1, upstream_subject=R38_UPSTREAM,
                                evidence=R38_MANIFEST, integration=integration,
                                test=test, test_source=test_source, kind='golden_identity')
    # Compute proposals, never silently accept them. The explicit coordinator
    # bundle must preserve these fields and supply confirmed set digests.
    for name, review in output.items():
        row = rows[name]
        review.update(predecessor_selector_sha256=SELECTOR_HASH,
                      old_digest=row['old_digest'], old_census_digest=row['old_census_digest'],
                      new_digest=row['new_digest'])
        try:
            review['introducing_commit'] = next(
                commit for commit in reversed(row['introducing_commits'])
                if sha(git(root, 'show', commit + ':' + name)) == row['new_digest'])
            unsealed = unsealed_review_paths(review)
            def digest(path):
                reader = evidence_bytes if path in unsealed else sealed_evidence
                return sha(reader(evidence_root, path))
            review['evidence_sha256'] = digest(review['evidence'])
            review['supplemental_evidence_sha256'] = {path: digest(path) for path in supplemental_paths(review)}
        except (ValueError, KeyError, StopIteration, subprocess.CalledProcessError):
            review['disposition'] = 'pending'
    return output


def declarations(root, source_root, files):
    env = dict(os.environ, GOPROXY='off', GOSUMDB='off', GOTOOLCHAIN='local',
               GOVCS='*:off', GOFLAGS='-mod=readonly -buildvcs=false')
    data = subprocess.run(['go', 'run', str(HERE / 'refreshcensus/main.go'), str(source_root)],
                          cwd=root, input=json.dumps(sorted(files)).encode(),
                          capture_output=True, check=True, env=env, timeout=120).stdout
    return json.loads(data)


def rebind_functions(old, old_decls, new_decls, blocks, digests):
    result = []
    by_file = {}
    for (file, a, b), n in sorted(blocks.items()):
        by_file.setdefault(file, []).append((a, b, n))
    for fn in old:
        name = fn['source']
        previous = [d for d in old_decls[name] if d['name'] == fn['name'] and d['span'] == fn['span']]
        require(len(previous) == 1, 'historical_declaration_missing:' + name + ':' + fn['name'])
        unchanged = digests[name] == fn['source_sha256']
        candidates = [d for d in new_decls[name] if d['name'] == fn['name'] and
                      d['receiver'] == previous[0]['receiver'] and
                      (not unchanged or d['span'] == fn['span'])]
        require(len(candidates) == 1, 'missing_or_ambiguous_declaration:' + name + ':' + fn['name'])
        span = candidates[0]['span']
        exact = [{'start': list(a), 'end': list(b), 'statements': n}
                 for a, b, n in by_file.get(fn['profile_file'], [])
                 if tuple(span[:2]) <= a < b <= tuple(span[2:])]
        require(bool(exact), 'compiler_blocks_missing:' + name + ':' + fn['name'])
        if unchanged:
            require(exact == fn['blocks'], 'unchanged_compiler_coordinates_differ:' + name + ':' + fn['name'])
        result.append({**fn, 'source_sha256': digests[name], 'span': span, 'blocks': exact})
    return result


def compiler_coordinates(root, census):
    files = {fn['source']: fn['source_sha256'] for fn in census['functions']}
    tracked = producer.git_blobs(root)
    digests = {name: sha(source(root, name, tracked)) for name in files}
    packages = sorted({report.package(fn['profile_file']) for fn in census['functions']})
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        oldroot = work / 'historical'
        for name, digest in files.items():
            data = git(root, 'show', OLD_CENSUS_SUBJECT + ':' + name)
            require(sha(data) == digest, 'historical_source_mismatch:' + name)
            path = oldroot / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        old = declarations(root, oldroot, files)
        new = declarations(root, root, files)
        entries = {entry['ImportPath']: entry for entry in producer.objects(
            producer.run(root, 'go', 'list', '-json', *packages))}
        require(set(entries) == set(packages), 'compiler_package_roster_mismatch')
        blocks = {}
        for i, pkg in enumerate(packages):
            _, fresh = producer.compiler_census(root, pkg, entries[pkg], root, tracked, work / str(i))
            require(not set(blocks) & set(fresh), 'duplicate_compiler_block')
            blocks.update(fresh)
        rebound = rebind_functions(census['functions'], old, new, blocks, digests)
        selected = report.census(rebound, packages)
        # Zero-counter metadata, not observed coverage. Historical hits cannot transfer.
        profile = ('mode: atomic\n' + ''.join(
            f'{f}:{a[0]}.{a[1]},{b[0]}.{b[1]} {n} 0\n'
            for (f, a, b), n in sorted(selected.items()))).encode()
        for name in files:
            require(sha(source(root, name, tracked)) == digests[name], 'source_changed_during_refresh:' + name)
        return {'profile_sha256': sha(profile), 'functions': rebound}, profile


def encoded(value):
    return (json.dumps(value, indent=2) + '\n').encode()


def successor(selector, census, rows, reviews, subject):
    require(set(rows) == set(reviews), 'missing_review')
    new = copy.deepcopy(selector)
    for name, row in rows.items():
        require(new['files'][name] == row['old_digest'], 'old_lock_mismatch:' + name)
        new['files'][name] = row['new_digest']
    new['census_sha256'] = sha(encoded(census))
    new['refresh'] = {'version': VERSION, 'subject': subject,
                      'predecessor_selector_sha256': SELECTOR_HASH,
                      'predecessor_census_sha256': attribution.NODE_CENSUS,
                      'review_set_sha256': review_set_sha256(reviews),
                      'receipt_set_sha256': receipt_set_sha256(reviews),
                      'bindings': {name: {**row, 'review': reviews[name]} for name, row in rows.items()}}
    return new


def validate_successor(root, selector, census, draft, expected, metadata):
    require(draft == expected, 'selector_successor_mismatch')
    require(draft['census_sha256'] == sha(encoded(census)) and
            census['profile_sha256'] == sha(metadata), 'new_census_digest_mismatch')
    require(draft['packages'] == selector['packages'], 'root_selection_changed')
    bindings = draft['refresh']['bindings']
    receipts = {name: row['review'] for name, row in bindings.items()}
    require(draft['refresh']['review_set_sha256'] == review_set_sha256(receipts)
            and draft['refresh']['receipt_set_sha256'] == receipt_set_sha256(receipts),
            'successor_review_set_digest_mismatch')
    tracked = producer.git_blobs(root)
    for name, digest in draft['files'].items():
        require(sha(source(root, name, tracked)) == digest, 'selector_source_mismatch:' + name)
    report.verify_node_source(root, census['functions'])
    packages = [report.NODE + '/' + p['package'] for p in selector['packages']]
    require(report.census(census['functions'], packages) ==
            producer.independent_blocks(metadata, {f['profile_file'] for f in census['functions']}),
            'compiler_census_mismatch')


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate_review_key:' + key)
        result[key] = value
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--subject', required=True)
    parser.add_argument('--evidence-root', type=Path, required=True)
    parser.add_argument('--reviews', type=Path, help='Coordinator-reviewed JSON dispositions')
    parser.add_argument('--output', type=Path, help='New external draft directory; omit for inventory')
    parser.add_argument('--verify', type=Path, help='Verify an external draft against fresh compiler metadata')
    parser.add_argument('--check-coordinates', action='store_true', help='Metadata-only dry run; emits no selector')
    args = parser.parse_args()
    root = args.root.resolve()
    exact_subject(root, args.subject)
    selector, census = fixture(root)
    rows = changes(root, selector, census)
    bundle = json.loads(args.reviews.read_bytes(), object_pairs_hook=no_duplicate_keys) if args.reviews else None
    reviews = bundle.get('reviews', {}) if isinstance(bundle, dict) else review_candidates(root, args.evidence_root, rows)
    require(isinstance(reviews, dict), 'review_bundle_missing')
    for name, row in rows.items():
        try:
            disposition = verify_review(root, args.evidence_root, name, row, reviews.get(name))
        except (ValueError, KeyError, subprocess.CalledProcessError) as exc:
            disposition = {'status': 'blocked', 'reason': str(exc), 'candidate': reviews.get(name)}
        print(json.dumps({'file': name, **row, 'review': disposition}), flush=True)
    require(not (args.output and args.verify), 'output_and_verify_mutually_exclusive')
    if not args.output and not args.verify and not args.check_coordinates:
        return
    if args.output or args.verify:
        require(args.reviews is not None, 'explicit_coordinator_reviews_required')
        accepted = validate_reviews(root, args.evidence_root, rows, bundle, args.subject)
        if args.output:
            output = args.output.resolve()
            require(not output.is_relative_to(root) and not output.exists(), 'new_external_output_required')
    fresh, metadata = compiler_coordinates(root, census)
    print(json.dumps({'compiler_functions': len(fresh['functions']),
                      'compiler_blocks': sum(len(f['blocks']) for f in fresh['functions']),
                      'metadata_sha256': sha(metadata),
                      'go_version': producer.run(root, 'go', 'version').decode().strip()}))
    if args.output or args.verify:
        # The compiler census can take minutes; do not publish using evidence
        # or predecessor bytes that changed after the first review check.
        exact_subject(root, args.subject)
        current_selector, current_census = fixture(root)
        require(current_selector == selector and current_census == census and
                changes(root, current_selector, current_census) == rows,
                'refresh_inputs_changed_during_census')
        require(validate_reviews(root, args.evidence_root, rows, bundle, args.subject) == accepted,
                'reviews_changed_during_census')
        draft = successor(selector, fresh, rows, accepted, args.subject)
        if args.verify:
            saved = json.loads((args.verify / 'selectors-r47.json').read_bytes(), object_pairs_hook=no_duplicate_keys)
            saved_census = json.loads((args.verify / 'node-direct-r47.json').read_bytes())
            saved_meta = (args.verify / 'compiler-r47.cover').read_bytes()
            require(saved_census == fresh and saved_meta == metadata, 'draft_compiler_metadata_mismatch')
            validate_successor(root, selector, saved_census, saved, draft, saved_meta)
            print('r47 draft verified; not activated')
            return
        validate_successor(root, selector, fresh, draft, draft, metadata)
        require(not (root / '.github/coverage/ordinary/node-direct-race/selectors-r47.json').exists(),
                'selector_version_already_exists')
        output.mkdir()
        (output / 'selectors-r47.json').write_bytes(encoded(draft))
        (output / 'node-direct-r47.json').write_bytes(encoded(fresh))
        (output / 'compiler-r47.cover').write_bytes(metadata)


if __name__ == '__main__':
    try:
        main()
    except ValueError as exc:
        print('refused: ' + str(exc), file=sys.stderr)
        sys.exit(1)
    except (KeyError, subprocess.CalledProcessError, OSError) as exc:
        print('refused: invalid or unavailable refresh input (' + type(exc).__name__ + ')', file=sys.stderr)
        sys.exit(1)
