"""Exercise each r47 reader with test-only exact pins and synthetic census bytes."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import attribution
from historical_selector_fixture import historical_checkout
import producer
import report

ORDINARY = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ORDINARY))
import r47
ROOT = ORDINARY.parents[2]
SPEC = importlib.util.spec_from_file_location('r47_diagnostic', ORDINARY / 'node-direct-race/diagnostic.py')
diagnostic = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(diagnostic)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Activation(unittest.TestCase):
    def setUp(self):
        self.selected = json.loads((ORDINARY / 'node-direct-race/selectors-r46.json').read_bytes())
        self.root = historical_checkout(self, ROOT, self.selected['files'])
        self.directory = self.root / '.github/coverage/ordinary'
        self.selector = self.directory / 'node-direct-race/selectors-r47.json'
        self.selector.parent.mkdir(parents=True)
        self.census = self.directory / 'node-direct-r47.json'
        # One real historical source-bound function; no actual r47 is generated.
        old = json.loads((ORDINARY / 'node-direct-r25.json').read_bytes())
        self.functions = [next(fn for fn in old['functions']
                               if fn['source_sha256'] == self.selected['files'].get(fn['source']))]
        self.census.write_text(json.dumps({'profile_sha256': 'b' * 64, 'functions': self.functions}))
        self.selected['census_sha256'] = sha(self.census.read_bytes())
        self.selected['refresh'] = {'subject': 'a' * 40, 'test_fixture_only': True}
        self.selector.write_text(json.dumps(self.selected))
        for name in ('common-direct/census.json', 'standard-token/representation-proposals.json'):
            path = self.directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ORDINARY / name).read_bytes())
        self.roster = json.loads((ORDINARY / 'standard-token/roster.json').read_bytes())
        self.subject = 'a' * 40
        for key, val in (('CENSUS_SHA256', sha(self.census.read_bytes())),
                         ('SELECTOR_SHA256', sha(self.selector.read_bytes()))):
            context = patch.object(r47, key, val)
            context.start()
            self.addCleanup(context.stop)

    def refusal_cases(self, call):
        # Real read must reject either absent or byte-altered form, and missing publication pins.
        for path in (self.selector, self.census):
            raw = path.read_bytes()
            with self.subTest(path=path.name, failure='changed'):
                path.write_bytes(raw + b' ')
                try:
                    call()
                finally:
                    path.write_bytes(raw)
            with self.subTest(path=path.name, failure='missing'):
                path.unlink()
                try:
                    call()
                finally:
                    path.write_bytes(raw)
        with patch.object(r47, 'SELECTOR_SHA256', None):
            call()

    def test_diagnostic_cli_selects_exact_r47_before_execution(self):
        args = ['--selector-version', 'r47', '--output', str(self.root / 'output')]
        with patch.object(diagnostic.Path, 'cwd', return_value=self.root), \
             patch.dict(os.environ, {'GITHUB_SHA': self.subject}), \
             patch.object(diagnostic.subprocess, 'check_output', return_value=self.subject), \
             patch.object(diagnostic, 'produce') as run:
            self.assertEqual(diagnostic.main(args), 0)
            self.assertEqual(run.call_args.args[2], self.selected)
            self.assertEqual(run.call_args.kwargs['selector_digest'], r47.SELECTOR_SHA256)
            run.reset_mock()
            def refused():
                self.assertEqual(diagnostic.main(args), 1)
                run.assert_not_called()
            self.refusal_cases(refused)

    def test_diagnostic_producer_rebinds_census_in_both_modes(self):
        def runner(_, __, package, ___, **kwargs):
            return {diagnostic.MODULE + '/' + package + '/toy.go:1.1,2.1': (1, 1)}
        def cross(root, output, group, coverage, **kwargs):
            return runner(root, output, coverage[0], [])
        for mode in ('normal', 'race'):
            output = self.root / mode
            diagnostic.produce(self.root, output, self.selected, self.subject, runner,
                               mode=mode, cross_runner=cross, selector_digest=r47.SELECTOR_SHA256)
            receipt = json.loads((output / 'provenance.json').read_bytes())
            self.assertEqual(receipt['run_mode'], mode)
            self.assertEqual(receipt['census_sha256'], r47.CENSUS_SHA256)
            self.assertEqual(receipt['selector_manifest_sha256'], r47.SELECTOR_SHA256)
            self.assertEqual(receipt['profile_sha256'], sha((output / 'coverage.out').read_bytes()))
        def refused():
            out = self.root / 'refused'
            with self.assertRaises((ValueError, FileNotFoundError)):
                diagnostic.produce(self.root, out, self.selected, self.subject, runner,
                                   cross_runner=cross, selector_digest=sha(self.selector_original))
            self.assertFalse(out.exists())
        self.selector_original = self.selector.read_bytes()
        self.refusal_cases(refused)

    def test_attribution_uses_r47_census_and_actual_locked_roots(self):
        def build():
            return attribution.build(self.root, {}, 'c' * 64, self.roster, selector_version='r47')
        with patch.object(attribution, 'reconcile', return_value={'common_effective_module_lock_verified': False}) as reconcile, \
             patch.object(attribution, 'representation_proposals', return_value={}):
            result = build()
            self.assertEqual(result['reviewed_node_template_sha256'], r47.CENSUS_SHA256)
            self.assertEqual(result['reviewed_race_selector_sha256'], r47.SELECTOR_SHA256)
            self.assertEqual(reconcile.call_args.args[2], self.functions)
            self.assertTrue(reconcile.call_args.args[5])
            self.assertEqual(sum(map(len, reconcile.call_args.args[4].values())), 2409)
            reconcile.reset_mock()
            def refused():
                with self.assertRaises((ValueError, FileNotFoundError)):
                    build()
                reconcile.assert_not_called()
            self.refusal_cases(refused)

    def test_producer_input_binds_r47_before_reconciliation(self):
        def read():
            return producer.inputs(self.root, self.subject, self.roster, None, None, None, None,
                                   normal_direct=self.root / 'direct', direct_normal=True, selector_version='r47')
        # The expensive downstream profile reader is a supplied boundary; the
        # actual dispatch, source verification, and publication pin check run.
        args = ['producer', '--checkout', str(self.root), '--subject', self.subject,
                '--selector-version', 'r47', '--output', str(self.root / 'producer'),
                '--direct-normal', '--normal-direct-dir', str(self.root / 'direct')]
        def supplied_compiler(root, subject, roster, output, paths, **kwargs):
            return producer.inputs(root, subject, roster, *paths, **kwargs)
        with patch.object(report, 'direct_normal_node', return_value=({}, 'd' * 64)) as profile, \
             patch.object(producer, 'produce', side_effect=supplied_compiler) as dispatch, \
             patch.object(sys, 'argv', args):
            producer.main()
            self.assertEqual(dispatch.call_args.kwargs['selector_version'], 'r47')
            _, receipts = read()
            self.assertEqual(receipts['normal_node']['status'], 'bound_partial_diagnostic')
            self.assertEqual(profile.call_args.args[2], self.census.read_bytes())
            self.assertEqual(profile.call_args.args[3], self.selector.read_bytes())
            profile.reset_mock()
            def refused():
                with self.assertRaises((ValueError, FileNotFoundError)):
                    read()
                with self.assertRaises((ValueError, FileNotFoundError)):
                    producer.main()
                profile.assert_not_called()
            self.refusal_cases(refused)

    def test_report_cli_uses_r47_and_refuses_before_output(self):
        out = self.root / 'report.json'
        args = ['report', '--checkout', str(self.root), '--subject', self.subject,
                '--selector-version', 'r47', '--output', str(out)]
        with patch.object(sys, 'argv', args), \
             patch.object(report.subprocess, 'check_output', return_value=self.subject):
            report.main()
            result = json.loads(out.read_bytes())
            self.assertEqual(result['node_census_sha256'], r47.CENSUS_SHA256)
            out.unlink()
            def refused():
                with self.assertRaises((ValueError, FileNotFoundError)):
                    report.main()
                self.assertFalse(out.exists())
            self.refusal_cases(refused)
