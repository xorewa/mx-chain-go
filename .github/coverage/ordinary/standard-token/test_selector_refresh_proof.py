"""TEST ONLY: synthetic Git objects and toy receipts, never review evidence."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import selector_refresh as s
import test_selector_refresh as existing


TEST_PROOF_MEMBERS = {
    'GOLDEN_SHA256SUMS', 'focused.log', 'source-and-copy.log', 'upstream-generator.log',
    'normal.log', 'race.log', 'vet.log', 'mutants.log', 'R165-byte-mutant.log',
    'generator_qual_sp218_block_transaction_wire_test.go',
    'generator_qual_sp218_result_wire_test.go', 'ordinary_wire_mutants.py',
}


class GoldenProofTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'repo'
        self.root.mkdir()
        self.evidence = Path(tmp.name) / 'evidence'
        self.evidence.mkdir()
        self.git('init', '-q')
        self.commit('synthetic parent', allow_empty=True)
        parent = self.git('rev-parse', 'HEAD').decode().strip()
        self.name = 'api/groups/blockGroup.go'
        self.test, self.test_source = s.GOLDEN_REVIEWS[self.name]
        self.write(self.root, self.test_source, ('func ' + self.test + '() {}\n').encode())
        self.goldens = {}
        self.tracked = {}
        declared = [test for test, _ in s.GOLDEN_REVIEWS.values()]
        for directory, external in s.GOLDEN_FIXTURE_DIRS.items():
            group = external.endswith('/groups')
            for i in range(51 if group else 26):
                test = declared[i % 2] if group else declared[2]
                leaf = f'{test}_synthetic_{i}.golden'
                path = f'{directory}/{leaf}'
                member = f'{external}/{leaf}'
                raw = f'non-authorizing fixture {i}\n'.encode()
                self.write(self.root, path, raw)
                self.write(self.evidence, member, raw)
                self.goldens[member] = s.sha(raw)
                self.tracked[member] = path
        self.git('add', '.')
        self.commit('synthetic reviewed fixtures')
        subject = self.git('rev-parse', 'HEAD').decode().strip()
        # The real tool is always fixed to the reviewed object. This test
        # substitutes only a temporary toy Git repository and toy evidence.
        patch = mock.patch.multiple(s, R38_ROUND1=parent, R38_ROUND2=subject,
                                    R38_MANIFEST='SHA256SUMS')
        patch.start()
        self.addCleanup(patch.stop)
        self.review = {'evidence': 'SHA256SUMS', 'subject': subject,
                       'previous_review_subject': parent, 'upstream_subject': s.R38_UPSTREAM,
                       'reviewing_lane': 'R38 + R57', 'test': self.test,
                       'test_source': self.test_source, 'integration': {'evidence': s.INTEGRATION}}
        for member in TEST_PROOF_MEMBERS:
            self.write(self.evidence, member, b'test-only placeholder\n')
        source = f'{s.R38_UPSTREAM} 77 identical\n'.encode()
        self.write(self.evidence, 'source-and-copy.log', source)
        self.write(self.evidence, 'upstream-generator.log', s.R38_UPSTREAM.encode() + b'\nexit=0\n')
        self.focused = ["go test -v -run '^TestQualSP218Ordinary(BlockRouteByteIdentity|TransactionRouteByteIdentity|NativeResultWireIdentity)$' ./api/groups ./node/external/transactionAPI"]
        self.focused += [f'--- PASS: {test} (0.00s)' for test in declared]
        self.focused += ['ok\tgithub.com/multiversx/mx-chain-go/api/groups\t0.01s',
                         'ok\tgithub.com/multiversx/mx-chain-go/node/external/transactionAPI\t0.01s',
                         'exit=0']
        self.update_focus()
        # Acceptance/authority is outside the subject of these tests.
        self.acceptance = mock.patch.object(s, 'golden_acceptance', autospec=True).start()
        self.addCleanup(mock.patch.stopall)

    @staticmethod
    def write(base, name, raw):
        path = base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.root)

    def commit(self, message, allow_empty=False):
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 '-c', 'commit.gpgsign=false', 'commit', '-qm', message,
                 *(['--allow-empty'] if allow_empty else []))

    def update_focus(self):
        self.write(self.evidence, 'focused.log', ('\n'.join(self.focused) + '\n').encode())

    def manifest(self, goldens=None, extra=(), missing=()):
        goldens = self.goldens if goldens is None else goldens
        self.write(self.evidence, 'GOLDEN_SHA256SUMS',
                   ''.join(f'{digest}  ./{name}\n' for name, digest in sorted(goldens.items())).encode())
        members = (TEST_PROOF_MEMBERS | set(goldens) | set(extra)) - set(missing)
        return ''.join(f'{s.sha((self.evidence / name).read_bytes())}  ./{name}\n'
                       for name in sorted(members)).encode()

    def verify(self, goldens=None, extra=(), missing=()):
        s.verify_golden_identity(self.root, self.evidence, self.name, self.review,
                                 self.manifest(goldens, extra, missing), {s.INTEGRATION: b'synthetic'})

    def test_exact_committed_goldens_pass_even_if_worktree_changes(self):
        member = next(iter(self.goldens))
        self.write(self.root, self.tracked[member], b'not the reviewed object')
        self.verify()
        self.acceptance.assert_called_once()

    def test_wrong_golden_byte_refused(self):
        member = next(iter(self.goldens))
        raw = b'different toy bytes'
        self.write(self.evidence, member, raw)
        with self.assertRaisesRegex(ValueError, 'golden_tracked_digest_mismatch'):
            self.verify({**self.goldens, member: s.sha(raw)})
        self.acceptance.assert_not_called()

    def test_extra_golden_refused(self):
        with self.assertRaisesRegex(ValueError, 'golden_tracked_roster_mismatch'):
            s.verify_tracked_goldens(self.root, {**self.goldens,
                                                 'goldens/groups/extra.golden': s.sha(b'extra')})

    def test_missing_golden_refused(self):
        fewer = dict(self.goldens)
        fewer.pop(next(iter(fewer)))
        with self.assertRaisesRegex(ValueError, 'golden_tracked_roster_mismatch'):
            s.verify_tracked_goldens(self.root, fewer)

    def test_renamed_golden_refused_even_with_same_count_and_bytes(self):
        original = next(iter(self.goldens))
        renamed = original.removesuffix('.golden') + '_renamed.golden'
        roster = dict(self.goldens)
        roster[renamed] = roster.pop(original)
        self.write(self.evidence, renamed, (self.evidence / original).read_bytes())
        with self.assertRaisesRegex(ValueError, 'golden_tracked_roster_mismatch'):
            self.verify(roster)

    def test_skipped_test_refused(self):
        self.focused[2] = self.focused[2].replace('PASS', 'SKIP')
        self.update_focus()
        with self.assertRaisesRegex(ValueError, 'review_test_nonpass'):
            self.verify()
        self.acceptance.assert_not_called()

    def test_missing_pass_line_refused(self):
        del self.focused[2]
        self.update_focus()
        with self.assertRaisesRegex(ValueError, 'review_test_pass_set_mismatch'):
            self.verify()

    def test_extra_test_refused(self):
        self.focused.insert(4, '--- PASS: TestUnrelated (0.00s)')
        self.update_focus()
        with self.assertRaisesRegex(ValueError, 'review_unexpected_test'):
            self.verify()

    def test_extra_manifest_member_refused(self):
        self.write(self.evidence, 'extra.log', b'toy extra')
        with self.assertRaisesRegex(ValueError, 'golden_proof_member_set_mismatch'):
            self.verify(extra=['extra.log'])

    def test_missing_required_generator_member_refused(self):
        with self.assertRaisesRegex(ValueError, 'golden_proof_members_missing'):
            self.verify(missing=['generator_qual_sp218_result_wire_test.go'])


class OrdinaryProofTests(unittest.TestCase):
    def setUp(self):
        f = existing.RefreshTests('test_combined_test_receipt_requires_pass_exit_and_bound_test')
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.fixture = f
        self.test_source = 'sample/sample_test.go'
        (f.root / self.test_source).write_text('package sample\nfunc TestF() {}\n')
        f.git('add', self.test_source)
        f.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
              '-c', 'commit.gpgsign=false', 'commit', '-qm', 'toy test supplier')
        self.subject = f.git('rev-parse', 'HEAD').strip()
        self.log = f.evidence / 'focused.log'
        self.basis = f.evidence / 'candidate.log'
        self.basis.write_text(self.subject + ' ' + self.test_source + '\n')

    def verify(self, lines):
        f = self.fixture
        self.log.write_text("go test -v -run '^TestF$' ./sample\n" + '\n'.join(lines) + '\nexit=0\n')
        (f.evidence / 'SUMS').write_text(''.join(s.sha(p.read_bytes()) + '  ' + p.name + '\n'
                                                 for p in (self.log, self.basis)))
        review = dict(f.review, subject=self.subject, kind='test', evidence=self.log.name,
                      evidence_sha256=s.sha(self.log.read_bytes()),
                      supplemental_evidence_sha256={self.basis.name: s.sha(self.basis.read_bytes())},
                      basis=self.basis.name, test='TestF', test_source=self.test_source)
        return s.verify_review(f.root, f.evidence, f.file, f.row, review)

    def test_ordinary_root_pass_required(self):
        self.assertEqual('TestF', self.verify(['--- PASS: TestF (0.00s)'])['test'])
        with self.assertRaisesRegex(ValueError, 'review_test_pass_set_mismatch'):
            self.verify(['    --- PASS: TestF/sub (0.00s)'])

    def test_ordinary_skips_refused(self):
        with self.assertRaisesRegex(ValueError, 'review_test_nonpass'):
            self.verify(['--- PASS: TestF (0.00s)', '    --- SKIP: TestF/sub (0.00s)'])

    def test_ordinary_extra_pass_refused(self):
        with self.assertRaisesRegex(ValueError, 'review_unexpected_test'):
            self.verify(['--- PASS: TestF (0.00s)', '--- PASS: TestOther (0.00s)'])


class TrackedObjectTests(unittest.TestCase):
    def test_nonregular_tracked_golden_refused(self):
        directory = 'api/groups/testdata/sp218-upstream-5123176d1f'
        entry = f'120000 blob {"0"*40}\t{directory}/fixture.golden\0'.encode()
        with mock.patch.object(s, 'git', return_value=entry):
            with self.assertRaisesRegex(ValueError, 'invalid_tracked_golden:'):
                s.verify_tracked_goldens(Path('.'), {})

    def test_nested_tracked_path_does_not_alias_flat_external_name(self):
        directory = 'api/groups/testdata/sp218-upstream-5123176d1f'
        entry = f'100644 blob {"0"*40}\t{directory}/nested/fixture.golden\0'.encode()
        with mock.patch.object(s, 'git', return_value=entry):
            with self.assertRaisesRegex(ValueError, 'unexpected_tracked_golden_path:'):
                s.verify_tracked_goldens(Path('.'), {})


class IndividualPassTests(unittest.TestCase):
    def test_root_and_its_subtest_pass(self):
        s.verify_test_passes(['=== RUN   TestF', '=== RUN   TestF/case',
                              '--- PASS: TestF (0.00s)', '    --- PASS: TestF/case (0.00s)'],
                             {'TestF'})

    def test_subtest_pass_is_not_root_pass(self):
        with self.assertRaisesRegex(ValueError, 'review_test_pass_set_mismatch'):
            s.verify_test_passes(['    --- PASS: TestF/case (0.00s)'], {'TestF'})

    def test_skipped_subtest_refused(self):
        with self.assertRaisesRegex(ValueError, 'review_test_nonpass'):
            s.verify_test_passes(['--- PASS: TestF (0.00s)', '    --- SKIP: TestF/case (0.00s)'], {'TestF'})

    def test_extra_started_test_refused(self):
        with self.assertRaisesRegex(ValueError, 'review_unexpected_test'):
            s.verify_test_passes(['--- PASS: TestF (0.00s)', '=== RUN   TestOther'], {'TestF'})

    def test_duplicate_pass_refused(self):
        with self.assertRaisesRegex(ValueError, 'review_test_pass_set_mismatch'):
            s.verify_test_passes(['--- PASS: TestF (0.00s)'] * 2, {'TestF'})

    def test_malformed_root_pass_refused(self):
        with self.assertRaisesRegex(ValueError, 'review_invalid_pass_line'):
            s.verify_test_passes(['--- PASS: TestF (not a duration)'], {'TestF'})


if __name__ == '__main__':
    unittest.main()
