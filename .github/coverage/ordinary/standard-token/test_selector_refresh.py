"""Unapplied successor checks: reviewed source identity, compiler coordinates and tamper refusal."""
import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import attribution
import report
import selector_refresh as s
from historical_selector_fixture import historical_checkout
from test_esdt_selector_provenance import d, ORDINARY


class RefreshTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.file = 'sample/sample.go'
        self.path = self.root / self.file
        self.path.parent.mkdir()
        self.path.write_text('package sample\nfunc F() int { return 3 }\n')
        old_digest = s.sha(self.path.read_bytes())
        self.git('init', '-q')
        self.git('add', self.file)
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 '-c', 'commit.gpgsign=false', 'commit', '-qm', 'historical test supplier')
        self.old_subject = self.git('rev-parse', 'HEAD').strip()
        self.path.write_text('package sample\nfunc F() int { return 4 }\n')
        self.git('add', self.file)
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 '-c', 'commit.gpgsign=false', 'commit', '-qm', 'test supplier')
        self.subject = self.git('rev-parse', 'HEAD').strip()
        self.digest = s.sha(self.path.read_bytes())
        self.evidence = self.root / 'review'
        self.evidence.mkdir()
        self.receipt = self.evidence / 'classification.tsv'
        self.receipt.write_text('file\thunk\tclass\tbasis\ttest\n' +
                                self.file + '\t1\tB\tunchanged result\tTestF\n')
        self.seal()
        self.row = {'old_digest': old_digest, 'old_census_digest': old_digest,
                    'new_digest': self.digest, 'introducing_commits': [self.subject]}
        self.review = {'disposition': 'accepted', 'subject': self.subject,
                       'kind': 'classification', 'evidence': 'classification.tsv', 'rows': [2],
                       'reviewing_lane': 'Fixture',
                       'predecessor_selector_sha256': s.SELECTOR_HASH,
                       'old_digest': old_digest, 'old_census_digest': old_digest,
                       'new_digest': self.digest, 'introducing_commit': self.subject,
                       'evidence_sha256': s.sha(self.receipt.read_bytes()),
                       'supplemental_evidence_sha256': {}}

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.root).decode()

    def seal(self):
        (self.evidence / 'SUMS').write_text(s.sha(self.receipt.read_bytes()) + '  classification.tsv\n')

    def bundle(self, reviews, subject=None):
        return dict(subject=subject or self.subject, predecessor_selector_sha256=s.SELECTOR_HASH,
                    reviews=reviews, review_set_sha256=s.review_set_sha256(reviews),
                    receipt_set_sha256=s.receipt_set_sha256(reviews))

    def validate(self, reviews=None, bundle=None):
        if bundle is None:
            bundle = self.bundle({self.file: self.review} if reviews is None else reviews)
        return s.validate_reviews(self.root, self.evidence, {self.file: self.row}, bundle, self.subject)

    def test_missing_review_refuses_before_generation(self):
        with self.assertRaisesRegex(ValueError, 'missing_review:sample/sample.go'):
            self.validate({})
        with self.assertRaisesRegex(ValueError, 'missing_review'):
            s.successor({'files': {self.file: self.row['old_digest']}}, {}, {self.file: self.row}, {}, self.subject)

    def test_unsealed_open_and_incomplete_review_refuse(self):
        self.assertEqual(s.sha(self.receipt.read_bytes()),
                         s.verify_review(self.root, self.evidence, self.file, self.row, self.review)['evidence_sha256'])
        self.receipt.write_text(self.receipt.read_text().replace('\tB\t', '\tD\t'))
        with self.assertRaisesRegex(ValueError, 'review_evidence_digest_mismatch'):
            s.verify_review(self.root, self.evidence, self.file, self.row, self.review)
        self.seal()
        with self.assertRaisesRegex(ValueError, 'review_receipt_evidence_digest_mismatch'):
            s.verify_review(self.root, self.evidence, self.file, self.row, self.review)
        self.review['evidence_sha256'] = s.sha(self.receipt.read_bytes())
        with self.assertRaisesRegex(ValueError, 'incomplete_or_unresolved_classification'):
            s.verify_review(self.root, self.evidence, self.file, self.row, self.review)
        self.receipt.write_text(self.receipt.read_text().replace('\tD\t', '\tB\t'))
        self.seal()
        self.review['evidence_sha256'] = s.sha(self.receipt.read_bytes())
        with self.assertRaisesRegex(ValueError, 'incomplete_or_unresolved_classification'):
            s.verify_review(self.root, self.evidence, self.file, self.row, {**self.review, 'rows': []})
        with self.assertRaisesRegex(ValueError, 'review_source_changed'):
            s.verify_review(self.root, self.evidence, self.file, self.row, {**self.review, 'subject': self.old_subject})

    def test_combined_test_receipt_requires_pass_exit_and_bound_test(self):
        test_source = 'sample/sample_test.go'
        (self.root / test_source).write_text('package sample\nfunc TestF() {}\n')
        self.git('add', test_source)
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 '-c', 'commit.gpgsign=false', 'commit', '-qm', 'review test supplier')
        subject = self.git('rev-parse', 'HEAD').strip()
        log = self.evidence / 'focused.log'
        basis = self.evidence / 'candidate.log'
        log.write_text("go test -v -run '^Test(F|G)$' ./sample\n--- PASS: TestF (0.00s)\nexit=0\n")
        basis.write_text(subject + ' ' + test_source + '\n')
        def seal_both():
            (self.evidence / 'SUMS').write_text(''.join(s.sha(p.read_bytes()) + '  ' + p.name + '\n'
                                                       for p in (log, basis)))
        seal_both()
        review = dict(self.review, subject=subject, kind='test', evidence=log.name,
                      evidence_sha256=s.sha(log.read_bytes()),
                      supplemental_evidence_sha256={basis.name: s.sha(basis.read_bytes())},
                      basis=basis.name, test='TestF', test_source=test_source)
        self.assertEqual(s.sha(log.read_bytes()),
                         s.verify_review(self.root, self.evidence, self.file, self.row, review)['evidence_sha256'])
        log.write_text(log.read_text().replace('exit=0', 'exit=1'))
        seal_both()
        with self.assertRaisesRegex(ValueError, 'review_receipt_evidence_digest_mismatch'):
            s.verify_review(self.root, self.evidence, self.file, self.row, review)
        review['evidence_sha256'] = s.sha(log.read_bytes())
        with self.assertRaisesRegex(ValueError, 'test_review_binding_mismatch'):
            s.verify_review(self.root, self.evidence, self.file, self.row, review)

    def test_receipt_predecessor_and_source_digest_refusals(self):
        for field, error in (
                ('predecessor_selector_sha256', 'review_predecessor_mismatch'),
                ('old_digest', 'review_old_digest_mismatch'),
                ('new_digest', 'review_new_digest_mismatch'),
                ('old_census_digest', 'review_old_census_digest_mismatch')):
            with self.subTest(field=field):
                wrong = {**self.review, field: '0' * 64}
                with self.assertRaisesRegex(ValueError, error):
                    self.validate({self.file: wrong})
        with self.assertRaisesRegex(ValueError, 'review_bundle_predecessor_mismatch'):
            self.validate(bundle={**self.bundle({self.file: self.review}),
                                  'predecessor_selector_sha256': '0' * 64})
        with self.assertRaisesRegex(ValueError, 'review_bundle_subject_mismatch'):
            self.validate(bundle=self.bundle({self.file: self.review}, self.old_subject))

    def test_nonancestor_and_wrong_bytes_introducing_commits_refuse(self):
        tree = self.git('rev-parse', 'HEAD^{tree}').strip()
        sibling = self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                           '-c', 'commit.gpgsign=false', 'commit-tree', tree,
                           '-p', self.old_subject, '-m', 'sibling test supplier').strip()
        self.assertEqual(self.digest, s.sha(self.git('show', sibling + ':' + self.file).encode()))
        with self.assertRaisesRegex(ValueError, 'review_introducing_commit_not_ancestor'):
            self.validate({self.file: {**self.review, 'introducing_commit': sibling}})
        with self.assertRaisesRegex(ValueError, 'review_introducing_commit_not_in_change_set'):
            self.validate({self.file: {**self.review, 'introducing_commit': self.old_subject}})
        row = {**self.row, 'introducing_commits': [self.old_subject, self.subject]}
        with self.assertRaisesRegex(ValueError, 'review_introducing_commit_source_mismatch'):
            s.verify_review(self.root, self.evidence, self.file, row,
                            {**self.review, 'introducing_commit': self.old_subject})

    def test_complete_set_and_reviewing_lane_binding(self):
        bundle = self.bundle({self.file: self.review})
        accepted = self.validate(bundle=bundle)
        self.assertEqual({self.file: self.review}, accepted)
        expected_digest = s.sha(json.dumps([[self.file, self.row['old_digest'], self.digest,
                                              self.subject, self.review['evidence_sha256']]],
                                            separators=(',', ':')).encode())
        self.assertEqual(expected_digest, bundle['review_set_sha256'])
        with self.assertRaisesRegex(ValueError, 'unexpected_review'):
            self.validate({self.file: self.review, 'extra.go': self.review})
        with self.assertRaisesRegex(ValueError, 'review_set_digest_mismatch'):
            self.validate(bundle={**bundle, 'review_set_sha256': '0' * 64})
        changed = {**self.review, 'reviewing_lane': 'AnotherLane'}
        with self.assertRaisesRegex(ValueError, 'receipt_set_digest_mismatch'):
            self.validate(bundle={**bundle, 'reviews': {self.file: changed}})
        with self.assertRaisesRegex(ValueError, 'reviewing_lane_missing'):
            self.validate({self.file: {**self.review, 'reviewing_lane': ''}})
        with self.assertRaisesRegex(ValueError, 'duplicate_review_key'):
            json.loads('{"sample.go":{},"sample.go":{}}', object_pairs_hook=s.no_duplicate_keys)

    def test_review_set_digest_uses_sorted_path_rows(self):
        other = {**self.review, 'old_digest': 'a' * 64, 'new_digest': 'b' * 64}
        reviews = {'z.go': other, self.file: self.review}
        ordered = [[self.file, self.review['old_digest'], self.review['new_digest'],
                    self.review['introducing_commit'], self.review['evidence_sha256']],
                   ['z.go', other['old_digest'], other['new_digest'],
                    other['introducing_commit'], other['evidence_sha256']]]
        self.assertEqual(s.sha(json.dumps(ordered, separators=(',', ':')).encode()),
                         s.review_set_sha256(reviews))
        self.assertEqual(s.review_set_sha256(reviews),
                         s.review_set_sha256(dict(reversed(list(reviews.items())))))

    def test_unsealed_review_exception_cannot_replace_normal_seal(self):
        with self.assertRaisesRegex(ValueError, 'unexpected_reclassification_receipt'):
            s.verify_review(self.root, self.evidence, self.file, self.row,
                            {**self.review, 'reclassification': {'evidence': self.receipt.name}})

    def test_golden_manifest_checks_all_members_and_duplicate_names(self):
        member = self.evidence / 'case.golden'
        member.write_bytes(b'reviewed bytes')
        raw = (s.sha(member.read_bytes()) + '  ./case.golden\n').encode()
        self.assertEqual({'case.golden': s.sha(member.read_bytes())},
                         s.manifest_entries(self.evidence, 'SHA256SUMS', raw))
        with self.assertRaisesRegex(ValueError, 'duplicate_or_invalid_review_manifest_path'):
            s.manifest_entries(self.evidence, 'SHA256SUMS', raw + raw)
        member.write_bytes(b'altered bytes')
        with self.assertRaisesRegex(ValueError, 'review_manifest_member_digest_mismatch'):
            s.manifest_entries(self.evidence, 'SHA256SUMS', raw)

    def test_golden_round2_requires_independent_acceptance_and_rejects_round1(self):
        produced = ('[2026-12-08 09:46 IST] R38 API byte identity round 2 f6b55bddbf '
                    'a21756e722 77 golden files round2 SHA256SUMS OK 11/11 hunks mapped '
                    '6 storage/decode error cases production 0')
        checked = ('[2026-12-08 09:52 IST] R57 recheck of f6b55bddbf: '
                   'ACCEPT for all three files (4/4, 4/4, 3/3 hunks). '
                   '77/77 goldens regenerated independently 5123176d1f, '
                   'byte-identical (51 HTTP, 26 native)')
        integration = {'round2_line': 1, 'r57_line': 2}
        s.golden_acceptance((produced + '\n' + checked).encode(), integration)
        with self.assertRaisesRegex(ValueError, 'golden_independent_acceptance_missing'):
            s.golden_acceptance((produced + '\n' + checked.replace('ACCEPT', 'REJECT')).encode(),
                                integration)
        name = 'api/groups/blockGroup.go'
        with self.assertRaisesRegex(ValueError, 'golden_round2_review_required'):
            s.verify_review(self.root, self.evidence, name, self.row, {**self.review, 'kind': 'test'})

    def test_new_version_preserves_roots_and_refuses_tampered_source_or_metadata(self):
        profile_file = report.NODE + '/' + self.file
        fn = dict(source=self.file, source_sha256=self.digest, profile_file=profile_file,
                  name='F', span=[2, 1, 2, 26],
                  blocks=[dict(start=[2, 14], end=[2, 25], statements=1)])
        metadata = ('mode: atomic\n' + profile_file + ':2.14,2.25 1 0\n').encode()
        census = dict(profile_sha256=s.sha(metadata), functions=[fn])
        selector = dict(files={self.file: self.row['old_digest']},
                        packages=[dict(package='sample', roots=['TestF'])])
        rows = {self.file: self.row}
        accepted = self.validate()
        draft = s.successor(selector, census, rows, accepted, self.subject)
        expected = s.successor(selector, census, rows, accepted, self.subject)
        self.assertEqual('r47', draft['refresh']['version'])
        self.assertEqual(s.review_set_sha256(accepted), draft['refresh']['review_set_sha256'])
        self.assertEqual(s.receipt_set_sha256(accepted), draft['refresh']['receipt_set_sha256'])
        self.assertEqual(selector['packages'], draft['packages'])
        self.assertEqual(self.row['old_digest'], selector['files'][self.file])
        s.validate_successor(self.root, selector, census, draft, expected, metadata)
        d.validate_files(self.root, draft['files'])
        report.verify_node_source(self.root, census['functions'])
        bad = copy.deepcopy(draft)
        bad['packages'][0]['roots'].append('TestExtra')
        with self.assertRaisesRegex(ValueError, 'selector_successor_mismatch'):
            s.validate_successor(self.root, selector, census, bad, expected, metadata)
        with self.assertRaisesRegex(ValueError, 'new_census_digest_mismatch'):
            s.validate_successor(self.root, selector, census, draft, expected, metadata.replace(b'1 0', b'1 1'))
        self.path.write_text(self.path.read_text().replace('return 4', 'return 5'))
        with self.assertRaisesRegex(ValueError, 'source_not_in_subject'):
            s.validate_successor(self.root, selector, census, draft, expected, metadata)
        with self.assertRaises(ValueError):
            d.validate_files(self.root, draft['files'])
        with self.assertRaisesRegex(ValueError, 'node_source_mismatch'):
            report.verify_node_source(self.root, census['functions'])

    def test_rebind_matches_receiver_not_similar_name_and_uses_new_compiler_blocks(self):
        profile_file = report.NODE + '/' + self.file
        fn = dict(source=self.file, source_sha256=self.row['old_digest'], profile_file=profile_file,
                  name='F', span=[2, 1, 2, 26], blocks=[dict(start=[2, 14], end=[2, 25], statements=1)])
        old = {self.file: [dict(name='F', receiver='*A', span=fn['span'])]}
        new = {self.file: [dict(name='F', receiver='*B', span=[2, 1, 2, 26]),
                           dict(name='F', receiver='*A', span=[5, 1, 5, 30])]}
        blocks = {(profile_file, (2, 14), (2, 25)): 1, (profile_file, (5, 15), (5, 29)): 2}
        result, = s.rebind_functions([fn], old, new, blocks, {self.file: self.digest})
        self.assertEqual([5, 1, 5, 30], result['span'])
        self.assertEqual([dict(start=[5, 15], end=[5, 29], statements=2)], result['blocks'])
        self.assertEqual(self.digest, result['source_sha256'])
        with self.assertRaisesRegex(ValueError, 'missing_or_ambiguous_declaration'):
            s.rebind_functions([fn], old, {self.file: new[self.file][:1]}, blocks, {self.file: self.digest})


class HistoricalTamperTest(unittest.TestCase):
    def test_immutable_predecessor_file_digest_checked(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            ordinary = root / '.github/coverage/ordinary'
            for name in ('node-direct-race/selectors-r46.json', 'node-direct-r25.json'):
                path = ordinary / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ORDINARY / name).read_bytes())
            actual, _ = s.fixture(root)
            self.assertEqual(json.loads((ORDINARY / 'node-direct-race/selectors-r46.json').read_bytes()), actual)
            lock = ordinary / 'node-direct-race/selectors-r46.json'
            lock.write_bytes(lock.read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'predecessor_lock_mismatch'):
                s.fixture(root)

    def test_historical_selector_refuses_tampered_bound_file(self):
        manifest = json.loads((ORDINARY / 'node-direct-race/selectors-r46.json').read_bytes())
        root = historical_checkout(self, ORDINARY.parents[2], manifest['files'])
        d.validate_files(root, manifest['files'])
        self.assertTrue(attribution.selector_lock(root, manifest)[1])
        name = 'api/groups/addressGroup.go'
        path = root / name
        path.write_bytes(path.read_bytes() + b'\n')
        with self.assertRaises(ValueError):
            d.validate_files(root, manifest['files'])
        self.assertEqual(({}, False), attribution.selector_lock(root, manifest))
