"""Detached multi-file coordinate weighting within a single reporting package."""
import unittest

import attribution
import producer
import report
from test_attribution import COMMON, EXTRA, NODE, ROSTER, compiler, manifest


class MultiFileWeightingTests(unittest.TestCase):
    def test_distinct_source_files_share_coordinates_not_statement_identity(self):
        first = manifest(NODE)
        second = manifest(NODE)
        second.update(name='OtherLabel', source='sample/other.go',
                      profile_file=NODE + '/other.go',
                      source_sha256=report.sha(b'synthetic second display source'),
                      blocks=[{'start': [1, 1], 'end': [2, 1], 'statements': 7}])
        # Distinct functions in two files of one package have the same
        # coordinate span but independent statement weights.
        census = compiler()
        for mode in attribution.MODES:
            row = census['mode'][mode][NODE]
            row['sources'][second['profile_file']] = second['source_sha256']
            row['blocks'] += [[second['profile_file'], 1, 1, 2, 1, 7],
                              [second['profile_file'], 5, 1, 6, 1, 11]]
        reviewed = attribution.reconcile(census, ROSTER, [first, second],
                                         [manifest(COMMON)], {NODE: ['TestLabel']}, True)

        a, b = first['profile_file'], second['profile_file']
        data = {
            'normal': [(a, 1, 2, 2, 1), (b, 1, 2, 7, 0), (b, 5, 6, 11, 1)],
            'race': [(b, 5, 6, 11, 0), (a, 5, 6, 3, 1),
                     (b, 1, 2, 7, 1), (a, 1, 2, 2, 0)],
        }
        # Independent oracles: reviewed 2+7, mixed 2+3+7+11.
        # Normal has seen 2+7+11 and hit 2+11; race has seen all
        # positive widths and hit 3+7. The zero-width coordinate is
        # intentionally not present in either counter list.
        oracle = {'normal': (2, 13, 20, 3, 3, 2),
                  'race': (7, 10, 23, 0, 4, 1)}
        self.assertEqual(11, reviewed['reviewed_template_statements'])
        self.assertIsNone(reviewed['full_ordinary_only_denominator'])
        self.assertEqual('NOT_EVALUATED', reviewed['status'])
        for mode, rows in data.items():
            with self.subTest(mode=mode):
                summary = reviewed['modes'][mode]
                self.assertEqual([NODE, EXTRA, COMMON],
                                 [r['package'] for r in summary['packages']])
                node = summary['packages'][0]
                self.assertEqual('reviewed_subset_only', node['status'])
                self.assertEqual((23, 5, 1, 9, 2, 14, 2), tuple(node[k] for k in (
                    'compiler_statements_mixed', 'compiler_blocks_mixed',
                    'compiler_zero_statement_blocks', 'reviewed_source_bound_statements',
                    'reviewed_source_bound_blocks', 'unresolved_mixed_statements',
                    'unresolved_mixed_positive_blocks')))
                self.assertEqual([('Label', a, 2), ('OtherLabel', b, 7)], [
                    (f['name'], f['profile_file'], f['review_template_statements']) for f in node['functions']])
                self.assertTrue(all(f['status'] == 'reviewed_source_bound' for f in node['functions']))
                self.assertEqual((33, 11, 3, 22, 5), tuple(summary[k] for k in (
                    'known_compiler_statements_mixed', 'reviewed_source_bound_statements',
                    'reviewed_source_bound_blocks', 'known_unresolved_mixed_statements',
                    'known_unresolved_mixed_positive_blocks')))

                raw = ('mode: atomic\n' + ''.join(
                    f'{file}:{start}.1,{end}.1 {width} {hits}\n'
                    for file, start, end, width, hits in rows)).encode()
                profile = report.parse_profile(raw)
                expected = report.census([first, second], [NODE])
                mixed = attribution.metadata_blocks(census['mode'][mode][NODE], NODE)
                reviewed_hit, mixed_hit, seen, missing, nblocks, missing_blocks = oracle[mode]
                self.assertEqual({
                    'expected_statements': 9, 'observed_statements': {'covered': reviewed_hit, 'total': 9},
                    'missing_statements': 0, 'complete_subset_statements': {'covered': reviewed_hit, 'total': 9},
                }, report.tally(expected, [profile]))
                result = producer.package_measure(mixed, profile, NODE)
                self.assertEqual((23, {'covered': mixed_hit, 'total': seen}, missing, 5, nblocks, missing_blocks),
                                 tuple(result[k] for k in ('expected_statements', 'observed_statements',
                                     'missing_statements', 'compiler_blocks', 'observed_blocks', 'missing_blocks')))
                self.assertEqual('partial', result['observation_status'])
                self.assertEqual('complete' if mode == 'race' else 'incomplete', result['status'])
                self.assertEqual(
                    {'covered': 10, 'total': 23} if mode == 'race' else None,
                    result['complete_subset_statements'])
