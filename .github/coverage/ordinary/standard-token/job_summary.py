"""Publish a bounded current-attempt §6 diagnostic in a separate reporting job."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

MODES = ('normal', 'race')
STATES = ('not_supplied', 'unavailable_or_invalid', 'bound_partial_diagnostic')
HERE = Path(__file__).resolve().parent


def require(condition):
    if not condition:
        raise ValueError('invalid standard-token summary input')


def number(value):
    require(type(value) is int and value >= 0)
    return value


def count(value):
    if value is None:
        return None
    require(set(value) == {'covered', 'total'})
    require(number(value['covered']) <= number(value['total']) and value['total'] > 0)
    return dict(value)


def mode_summary(row):
    expected = row['expected_statements']
    missing = row['missing_statements']
    observed = count(row['observed_statements'])
    complete = count(row['complete_subset_statements'])
    if expected is None:
        require(missing is None and observed is None and complete is None)
    else:
        require(number(expected) > 0 and number(missing) <= expected)
        require((observed['total'] if observed else 0) + missing == expected)
        require(complete == (observed if missing == 0 else None))
    return {'expected_statements': expected, 'observed_statements': observed,
            'missing_statements': missing, 'complete_subset_statements': complete}


def roster_paths(roster):
    require(roster['schema'] == 'standard-token-provisional-roster-v1')
    packages = roster['node'] + roster['common']
    require(len(roster['node']) == 35 and len(roster['common']) == 5 and len(set(packages)) == 40)
    for module, prefix in (('node', 'github.com/multiversx/mx-chain-go'),
                           ('common', 'github.com/multiversx/mx-chain-vm-common-go')):
        require(all(re.fullmatch(re.escape(prefix) + r'(?:/[a-zA-Z0-9_-]+)*', p)
                    for p in roster[module]))
    return packages


def project(data, subject, roster):
    require(re.fullmatch(r'[a-f0-9]{40}', subject) is not None)
    require(data['schema'] == 'standard-token-diagnostic-v1' and data['subject'] == subject)
    require(data['status'] == 'NOT_EVALUATED' and data['full_standard_token'] == {
        'expected_statements': None, 'covered_statements': None, 'percent': None})
    require(data['full_common_module_profile'] == 'not_supplied')
    require([r['package'] for r in data['packages']] == roster_paths(roster))
    inputs = {}
    modes = {}
    for mode in MODES:
        for module in ('node', 'common'):
            key = mode + '_' + module
            state = data['inputs'][key]['status']
            require(state in STATES)
            inputs[key] = state
        summary = mode_summary(data['attributed_subset'][mode])
        rows = [mode_summary(r[mode]) for r in data['packages']]
        for field in ('expected_statements', 'missing_statements'):
            terms = [r[field] for r in rows if r[field] is not None]
            require(summary[field] == (sum(terms) if terms else None))
        terms = [r['observed_statements'] for r in rows if r['observed_statements'] is not None]
        observed = {k: sum(r[k] for r in terms) for k in ('covered', 'total')} if terms else None
        require(summary['observed_statements'] == observed)
        modes[mode] = summary
    result = {'subject': subject, 'status': 'NOT_EVALUATED', 'inputs': inputs,
              'attributed_subset': modes, 'full_standard_token': None}
    if 'normal_measurement' in data:
        require(data['normal_measurement'] in ('mixed_primary', 'direct_selected'))
        result['normal_measurement'] = data['normal_measurement']
    if 'reviewed_breakdown' in data:
        result['reviewed_breakdown'] = validate_breakdown(data['reviewed_breakdown'], modes)
    return result


def validate_breakdown(value, totals):
    require(set(value) == set(MODES))
    output = {}
    for mode in MODES:
        require(set(value[mode]) == {'generated', 'handwritten'})
        rows = {kind: mode_summary(value[mode][kind]) for kind in ('generated', 'handwritten')}
        for field in ('expected_statements', 'missing_statements'):
            terms = [r[field] for r in rows.values() if r[field] is not None]
            require(totals[mode][field] == (sum(terms) if terms else None))
        terms = [r['observed_statements'] for r in rows.values() if r['observed_statements'] is not None]
        observed = {k: sum(r[k] for r in terms) for k in ('covered', 'total')} if terms else None
        require(totals[mode]['observed_statements'] == observed)
        output[mode] = rows
    return output


def publish(path, subject, roster, output):
    """Only fixed subject/enum/count fields cross the job boundary."""
    raw = path.read_bytes()
    value = project(json.loads(raw), subject, roster)
    value['report_sha256'] = hashlib.sha256(raw).hexdigest()
    with output.open('a', encoding='utf-8') as stream:
        stream.write('summary=' + json.dumps(value, separators=(',', ':')) + '\n')


def display(value, subject, roster):
    require(re.fullmatch(r'[a-f0-9]{40}', subject) is not None)
    packages = roster_paths(roster)
    lines = ['# Standard-token regression scope (provisional)',
             f'Subject: {subject}', 'Full ordinary-only coverage: NOT_EVALUATED',
             'Numerator / denominator / functions below 90%: unavailable',
             f'Roster: {len(roster["node"])} Node + {len(roster["common"])} Common = {len(packages)} packages']
    if value is not None:
        require(value['subject'] == subject and value['status'] == 'NOT_EVALUATED'
                and value['full_standard_token'] is None)
        require(re.fullmatch(r'[a-f0-9]{64}', value['report_sha256']) is not None)
        require(set(value['inputs']) == {m + '_' + n for m in MODES for n in ('node', 'common')})
        require(all(s in STATES for s in value['inputs'].values()))
        lines.append('Current diagnostic report SHA-256: ' + value['report_sha256'])
        for mode in MODES:
            s = mode_summary(value['attributed_subset'][mode])
            observed = s['observed_statements']
            complete = s['complete_subset_statements']
            lines.append(f'{mode}: Node={value["inputs"][mode+"_node"]}; Common={value["inputs"][mode+"_common"]}')
            lines.append(f'  Reviewed expected: {s["expected_statements"]}; missing: {s["missing_statements"]}')
            lines.append('  Observed subset: ' + (f'{observed["covered"]}/{observed["total"]}' if observed else 'unavailable'))
            lines.append('  Complete reviewed subset: ' + (f'{complete["covered"]}/{complete["total"]} ({100 * complete["covered"] / complete["total"]:.2f}%)' if complete else 'unavailable'))
        if value.get('normal_measurement') == 'direct_selected':
            lines.append('Normal and race Node observations use the same reviewed direct selector; mixed primary is separate.')
        else:
            require(value.get('normal_measurement', 'mixed_primary') == 'mixed_primary')
            lines.append('Normal Node observations may come from the mixed primary profile.')
        if 'reviewed_breakdown' in value:
            breakdown = validate_breakdown(value['reviewed_breakdown'], value['attributed_subset'])
            for mode in MODES:
                for kind, row in breakdown[mode].items():
                    n = row['complete_subset_statements']
                    value_text = f'{n["covered"]}/{n["total"]} ({100*n["covered"]/n["total"]:.2f}%)' if n else 'unavailable'
                    lines.append(f'{mode} {kind} reviewed subset: {value_text}')
        lines.append('Neither mode is the full ordinary-only scope.')
    else:
        lines.append('Current diagnostic report unavailable; no coverage counters inferred.')
    lines.extend(['', 'Proposed package roster:'] + ['- ' + p for p in packages])
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--subject', required=True)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--publish', type=Path)
    args = parser.parse_args()
    roster = json.loads((HERE / 'roster.json').read_bytes())
    if args.publish is not None:
        require(args.report is not None)
        publish(args.report, args.subject, roster, args.publish)
        return
    value = os.environ.get('STANDARD_TOKEN_DIAGNOSTIC', '')
    if value.startswith(('figure-v1:', 'figure-v2:')):
        # Current full-roster report. Preserve the older diagnostic path
        # for historical receipts and their independent tests.
        import figure
        figure.display(figure.decode_summary(value), args.subject)
        return
    try:
        text = display(json.loads(value) if value else None, args.subject, roster)
    except (ValueError, TypeError, KeyError, AttributeError):
        text = display(None, args.subject, roster)
    sys.stdout.write(text)
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with Path(summary).open('a', encoding='utf-8') as stream:
            stream.write(text)


if __name__ == '__main__':
    main()
