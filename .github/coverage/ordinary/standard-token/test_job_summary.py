"""Synthetic report-to-CI-output fixtures, no product tests or network."""
import copy
import hashlib
import json
import contextlib
import io
import os
import sys
from unittest.mock import patch
from pathlib import Path
import tempfile
import unittest

import job_summary as summary


class JobSummaryTests(unittest.TestCase):
    def setUp(self):
        self.roster = json.loads((summary.HERE / 'roster.json').read_text())
        self.subject = 'a' * 40
        self.empty = dict(expected_statements=None, observed_statements=None,
                          missing_statements=None, complete_subset_statements=None)
        self.zero = dict(expected_statements=2, observed_statements={'covered': 0, 'total': 2},
                         missing_statements=0, complete_subset_statements={'covered': 0, 'total': 2})
        self.missing = dict(expected_statements=2, observed_statements=None,
                            missing_statements=2, complete_subset_statements=None)
        rows = [{'package': p, 'normal': copy.deepcopy(self.empty), 'race': copy.deepcopy(self.empty)}
                for p in self.roster['node'] + self.roster['common']]
        rows[0].update(normal=self.zero, race=self.missing)
        self.report = dict(schema='standard-token-diagnostic-v1', subject=self.subject,
                           status='NOT_EVALUATED', full_standard_token=dict(
                               expected_statements=None, covered_statements=None, percent=None),
                           full_common_module_profile='not_supplied', packages=rows,
                           inputs={m+'_'+n: {'status': 'bound_partial_diagnostic' if (m,n)==('normal','node')
                                             else 'not_supplied'}
                                   for m in summary.MODES for n in ('node','common')},
                           attributed_subset={'normal': self.zero, 'race': self.missing})

    def test_publish_and_render_preserves_zero_and_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = json.dumps(self.report).encode()
            (root/'report.json').write_bytes(raw)
            summary.publish(root/'report.json', self.subject, self.roster, root/'output')
            value = json.loads((root/'output').read_text().removeprefix('summary='))
            self.assertEqual(value['report_sha256'], hashlib.sha256(raw).hexdigest())
            self.assertEqual(value['attributed_subset'], {'normal': self.zero, 'race': self.missing})
            self.assertIsNone(value['full_standard_token'])
            text = summary.display(value, self.subject, self.roster)
            self.assertIn('Full ordinary-only coverage: NOT_EVALUATED', text)
            self.assertIn('Complete reviewed subset: 0/2 (0.00%)', text)
            self.assertIn('race: Node=not_supplied; Common=not_supplied', text)
            self.assertIn('Observed subset: unavailable', text)
            self.assertIn('mixed primary profile', text)
            self.assertEqual(sum(line.startswith('- github.com/') for line in text.splitlines()), 40)

    def test_direct_measurement_and_disjoint_breakdown(self):
        self.report['normal_measurement'] = 'direct_selected'
        self.report['reviewed_breakdown'] = {
            'normal': {'generated': self.empty, 'handwritten': self.zero},
            'race': {'generated': self.empty, 'handwritten': self.missing}}
        value = summary.project(self.report, self.subject, self.roster)
        value['report_sha256'] = 'c' * 64
        report = summary.display(value, self.subject, self.roster)
        self.assertIn('same reviewed direct selector', report)
        self.assertIn('normal handwritten reviewed subset: 0/2 (0.00%)', report)
        self.assertIn('race handwritten reviewed subset: unavailable', report)
        invalid = copy.deepcopy(self.report)
        invalid['reviewed_breakdown']['race']['generated'] = self.zero
        with self.assertRaises(ValueError):
            summary.project(invalid, self.subject, self.roster)

    def test_missing_report_keeps_roster_but_not_counts(self):
        text = summary.display(None, self.subject, self.roster)
        self.assertIn('Current diagnostic report unavailable', text)
        self.assertIn('functions below 90%: unavailable', text)
        self.assertNotIn('Observed subset:', text)
        self.assertEqual(sum(line.startswith('- github.com/') for line in text.splitlines()), 40)

    def test_source_or_aggregate_mismatch_not_published(self):
        wrong = copy.deepcopy(self.report)
        wrong['subject'] = 'b' * 40
        with self.assertRaises(ValueError):
            summary.project(wrong, self.subject, self.roster)
        wrong = copy.deepcopy(self.report)
        wrong['packages'][0]['normal'] = self.empty
        with self.assertRaises(ValueError):
            summary.project(wrong, self.subject, self.roster)

    def test_projection_does_not_transfer_unreviewed_content(self):
        self.report['packages'][0]['extra'] = 'irrelevant synthetic metadata'
        self.report['inputs']['normal_node']['extra'] = 'synthetic decoration'
        value = summary.project(self.report, self.subject, self.roster)
        self.assertNotIn('synthetic', json.dumps(value))
        self.assertEqual(set(value), {'subject', 'status', 'inputs', 'attributed_subset', 'full_standard_token'})

    def test_report_only_job_uses_existing_attempt_and_does_not_gate(self):
        workflow = (summary.HERE.parents[2] / 'workflows/drwa-ci.yml').read_text()
        export = workflow.split('      - name: Export bounded standard-token summary', 1)[1].split('      - name:', 1)[0]
        self.assertIn("if: always() && steps.standard-token-diagnostic.outcome == 'success'", export)
        self.assertIn('continue-on-error: true', export)
        self.assertIn('steps.standard-token-diagnostic.outputs.directory', export)
        job = workflow.split('  standard-token-report:\n', 1)[1].split('  ordinary-named:\n', 1)[0]
        self.assertIn('needs: coverage', job)
        self.assertIn('if: always()', job)
        self.assertIn('continue-on-error: true', job)
        self.assertIn('needs.coverage.outputs.standard-token-summary', job)
        self.assertNotIn('go test', job)

    def test_cli_producer_and_consumer_current_attempt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = json.dumps(self.report).encode()
            (root/'report.json').write_bytes(raw)
            with patch.object(sys, 'argv', ['summary', '--subject', self.subject,
                                            '--report', str(root/'report.json'), '--publish', str(root/'output')]):
                summary.main()
            value = (root/'output').read_text().removeprefix('summary=')
            for supplied in (value, '{', ''):
                with self.subTest(supplied=bool(supplied)), patch.object(sys, 'argv', ['summary', '--subject', self.subject]), \
                     patch.dict(os.environ, {'STANDARD_TOKEN_DIAGNOSTIC': supplied,
                                             'GITHUB_STEP_SUMMARY': str(root/'step')}, clear=True), \
                     contextlib.redirect_stdout(io.StringIO()) as capture:
                    (root/'step').write_text('')
                    summary.main()
                    self.assertEqual(capture.getvalue(), (root/'step').read_text())
                    if supplied == value:
                        self.assertIn('Complete reviewed subset: 0/2', capture.getvalue())
                    else:
                        self.assertIn('Current diagnostic report unavailable', capture.getvalue())
