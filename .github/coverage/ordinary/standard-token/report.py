"""Current-attempt, read-only standard-token diagnostic; never a coverage gate."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

NODE = 'github.com/multiversx/mx-chain-go'
COMMON = 'github.com/multiversx/mx-chain-vm-common-go'
MOD = 'github.com/xorewa/mx-chain-vm-common-go'
PIN = 'f15e7a9fce708a937ffbff92749ac22b7cb61e12'
VERSION = 'v0.0.0-20261130171718-f15e7a9fce70'
SUM = 'h1:8x+Vz+xNuki97gWgvZTVDUJQAnK2gbjGxDOlvKwZ3L4='
MOD_SUM = 'h1:Lk2ZNxVCThYFbFhjXxy1S8PwqjcEnF7uvTQ0QvA4BbQ='
F3_COMMON_SELECTOR = "543ae0b646643d2184a4557108571968625b51cb348ca210eecf375722d791e5"
F3_SECOND_COMMON_SELECTOR = "19a13da4e4fa4ce6710fd5e9eb9d0c46803cbcf7005ebde285be47fa5452b0b2"
F3_THIRD_COMMON_SELECTOR = "981d53c988f2546689e331619709fd8781bd194dc047e5956964a8fe0700f35e"
F4_COMMON_SELECTOR = '61eb64d392460a1b2da56d42b43530d7c8ba170be207caae392d59141cf36780'
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import r47
COVER = re.compile(r'([^\s:]+):(\d+)\.(\d+),(\d+)\.(\d+) (\d+) (\d+)')


def need(condition, code):
    if not condition:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(directory, name):
    path = directory / name
    need(not directory.is_symlink() and not path.is_symlink() and path.is_file(), 'artifact_absent')
    return path.read_bytes()


def obj(directory, name):
    return json.loads(read(directory, name))


def package(file):
    return file.rsplit('/', 1)[0]


def coordinate(file, start, end, allow_empty=False):
    need(len(start) == len(end) == 2 and all(type(n) is int and n > 0 for n in (*start, *end))
         and (tuple(start) < tuple(end) or (allow_empty and tuple(start) == tuple(end))), 'invalid_coordinate')
    return file, tuple(start), tuple(end)


def parse_profile(raw):
    lines = raw.decode().splitlines()
    need(bool(lines) and lines[0] == 'mode: atomic', 'invalid_profile_mode')
    result = {}
    for line in lines[1:]:
        match = COVER.fullmatch(line)
        need(match is not None, 'invalid_profile_row')
        f, *nums = match.groups()
        a, b, c, d, width, hits = map(int, nums)
        key = coordinate(f, (a, b), (c, d), allow_empty=width == 0)
        old = result.get(key)
        need(old is None or old[0] == width, 'conflicting_profile_width')
        result[key] = (width, hits > 0 or (old is not None and old[1]))
    need(bool(result), 'empty_profile')
    return result


def census(functions, roster):
    blocks, identities = {}, set()
    spans = defaultdict(list)
    for fn in functions:
        file, source = fn['profile_file'], fn['source']
        need(package(file) in roster and file.endswith('/' + source), 'manifest_outside_roster')
        need(re.fullmatch(r'[a-f0-9]{64}', fn['source_sha256']) is not None, 'invalid_source_digest')
        need(not Path(source).is_absolute() and '..' not in Path(source).parts, 'invalid_source_path')
        span = fn['span']
        need(len(span) == 4, 'invalid_function_span')
        _, first, last = coordinate(file, span[:2], span[2:])
        identity = file, tuple(span), fn['name']
        need(identity not in identities and bool(fn['blocks']), 'duplicate_or_empty_function')
        identities.add(identity)
        for b in fn['blocks']:
            key = coordinate(file, b['start'], b['end'])
            width = b['statements']
            need(type(width) is int and width >= 0 and first <= key[1] < key[2] <= last, 'invalid_manifest_block')
            need(key not in blocks, 'duplicate_manifest_block')
            blocks[key] = width
            spans[file].append((key[1], key[2]))
    for intervals in spans.values():
        ordered = sorted(intervals)
        need(all(a[1] <= b[0] for a, b in zip(ordered, ordered[1:])), 'overlapping_manifest_blocks')
    need(bool(blocks), 'empty_manifest')
    return blocks


def tally(expected, profiles):
    """Join exact compatible blocks by logical hit; absence is not a zero counter."""
    observed = {}
    for profile in profiles:
        for key, (width, hit) in profile.items():
            if key not in expected:
                continue
            need(width == expected[key], 'manifest_profile_width_mismatch')
            observed[key] = bool(hit or observed.get(key, False))
    total = sum(expected.values())
    seen = sum(expected[k] for k in observed)
    hit = sum(expected[k] for k, yes in observed.items() if yes)
    return {'expected_statements': total or None, 'observed_statements': {'covered': hit, 'total': seen} if seen else None,
            'missing_statements': total - seen if total else None,
            'complete_subset_statements': {'covered': hit, 'total': total} if total and all(key in observed for key, width in expected.items()
                 if width > 0 or key[1] < key[2]) else None}


def counts(profile, pkg):
    values = [v for k, v in profile.items() if package(k[0]) == pkg]
    return {'covered': sum(n for n, h in values if h), 'total': sum(n for n, _ in values)} if values else None


def validated_report(directory, report_name, manifest_name, functions, raw, roster):
    manifest_raw = read(directory, manifest_name)
    manifest = json.loads(manifest_raw)
    profile_sha = sha(raw)
    need(manifest == {'profile_sha256': profile_sha, 'functions': functions}, 'bound_manifest_mismatch')
    report = obj(directory, report_name)
    need(report.get('profile_status') == 'present' and report.get('profile_mode') == 'atomic'
         and report.get('profile_sha256') == profile_sha and report.get('manifest_sha256') == sha(manifest_raw),
         'function_report_binding_mismatch')
    profile = parse_profile(raw)
    expected = census(functions, roster)
    check = tally(expected, [profile])
    observed = check['observed_statements'] or {'covered': 0, 'total': 0}
    need(report.get('expected_statements') == check['expected_statements']
         and report.get('observed_statements') == observed
         and report.get('aggregate_statements') == check['complete_subset_statements'], 'function_report_count_mismatch')
    return profile, profile_sha


def verify_node_source(root, functions):
    for fn in functions:
        source = fn['source']
        need(not Path(source).is_absolute() and '..' not in Path(source).parts, 'invalid_source_path')
        path = root / source
        need(path.resolve().is_relative_to(root.resolve()) and path.is_file()
             and sha(path.read_bytes()) == fn['source_sha256'], 'node_source_mismatch')


def normal_node(directory, functions, roster):
    receipt = obj(directory, 'input.json')
    need(receipt.get('status') == 'bound' and receipt.get('profile_before') == 'absent'
         and receipt.get('primary_outcome') == 'success', 'normal_input_unbound')
    raw = read(directory, 'coverage-input.cover')
    need(receipt.get('profile_sha256') == sha(raw), 'normal_profile_digest_mismatch')
    return validated_report(directory, 'node-direct-r25.json', 'node-direct-r25-bound-manifest.json', functions, raw, roster)


def direct_normal_node(directory, subject, template, selectors, functions, roster):
    # The ordinary-only selected normal producer is distinct from the mixed primary.
    # A missing or invalid direct receipt must never silently fall back to mixed data.
    receipt = obj(directory, 'provenance.json')
    raw = read(directory, 'coverage.out')
    selected = json.loads(selectors)
    need(receipt == {'run_mode': 'normal', 'subject': subject,
                     'selector_review_sha256': selected['review_sha256'],
                     'selector_manifest_sha256': sha(selectors), 'census_sha256': sha(template),
                     'profile_sha256': sha(raw), 'test_exit': 0}, 'direct_normal_receipt_mismatch')
    need(type(receipt['test_exit']) is int, 'invalid_test_exit')
    profile = parse_profile(raw)
    packages = {NODE + '/' + p['package'] for p in selected['packages']}
    need(packages <= set(roster) and all(package(key[0]) in packages for key in profile),
         'direct_normal_profile_outside_selection')
    tally(census(functions, roster), [profile])  # validate all shared compiler widths
    return profile, sha(raw)


def race_node(input_dir, report_dir, subject, template, selectors, functions, roster):
    receipt = obj(report_dir, 'provenance.json')
    raw = read(input_dir, 'coverage.out')
    need(receipt == {'run_mode': 'race', 'subject': subject, 'selector_review_sha256':
                      '8bd94f4dd795da74a2522c6d5b006bca1310fa352c9d1b1c818b678f449b7554',
                      'selector_manifest_sha256': sha(selectors), 'census_sha256': sha(template),
                      'profile_sha256': sha(raw), 'test_exit': 0, 'status': 'caller_receipt_matched'},
         'race_receipt_mismatch')
    need(type(receipt['test_exit']) is int, 'invalid_test_exit')
    return validated_report(report_dir, 'report.json', 'bound-manifest.json', functions, raw, roster)


def common_selector(root, version):
    if version == "base":
        return None
    need(version in ("f4-r1", "f3-r33", "f3-r39", "f3-r43"), "invalid_common_selector_version")
    directory = root / ".github/coverage/ordinary/common-direct"
    raw = (directory / "selectors-f4-r1.json").read_bytes()
    need(sha(raw) == F4_COMMON_SELECTOR, "invalid_common_selector_digest")
    selection = json.loads(raw)
    need(sha((directory / selection["fixture"]["path"]).read_bytes()) == selection["fixture"]["sha256"],
         "invalid_common_fixture_digest")
    return {"manifest_sha256": F4_COMMON_SELECTOR, "selection": selection}

def common_f3_selector(root, version):
    if version in ("base", "f4-r1"):
        return None
    need(version in ("f3-r33", "f3-r39", "f3-r43"), "invalid_common_selector_version")
    directory = root / ".github/coverage/ordinary/common-direct"
    raw = (directory / "selectors-f3-r33.json").read_bytes()
    need(sha(raw) == F3_COMMON_SELECTOR, "invalid_common_f3_selector_digest")
    selection = json.loads(raw)
    need(selection["predecessor_sha256"] == F4_COMMON_SELECTOR, "invalid_common_f3_predecessor")
    need(sha((directory / selection["fixture"]["path"]).read_bytes()) == selection["fixture"]["sha256"],
         "invalid_common_f3_fixture_digest")
    return {"manifest_sha256": F3_COMMON_SELECTOR, "selection": selection}


def common_f3_second_selector(root, version):
    if version in ("base", "f4-r1", "f3-r33"):
        return None
    need(version in ("f3-r39", "f3-r43"), "invalid_common_selector_version")
    directory = root / ".github/coverage/ordinary/common-direct"
    raw = (directory / "selectors-f3-r39.json").read_bytes()
    need(sha(raw) == F3_SECOND_COMMON_SELECTOR, "invalid_common_f3_second_selector_digest")
    selection = json.loads(raw)
    need(selection["predecessor_sha256"] == F3_COMMON_SELECTOR, "invalid_common_f3_second_predecessor")
    need(sha((directory / selection["fixture"]["path"]).read_bytes()) == selection["fixture"]["sha256"],
         "invalid_common_f3_second_fixture_digest")
    return {"manifest_sha256": F3_SECOND_COMMON_SELECTOR, "selection": selection}


def common_f3_third_selector(root, version):
    if version in ("base", "f4-r1", "f3-r33", "f3-r39"):
        return None
    need(version == "f3-r43", "invalid_common_selector_version")
    directory = root / ".github/coverage/ordinary/common-direct"
    raw = (directory / "selectors-f3-r43.json").read_bytes()
    need(sha(raw) == F3_THIRD_COMMON_SELECTOR, "invalid_common_f3_third_selector_digest")
    selection = json.loads(raw)
    need(selection["predecessor_sha256"] == F3_SECOND_COMMON_SELECTOR, "invalid_common_f3_third_predecessor")
    need(sha((directory / selection["fixture"]["path"]).read_bytes()) == selection["fixture"]["sha256"],
         "invalid_common_f3_third_fixture_digest")
    return {"manifest_sha256": F3_THIRD_COMMON_SELECTOR, "selection": selection}


def common_mode(directory, mode, root, template, functions, roster, common_selector_version="base"):
    summary = obj(directory, 'summary.json')
    lock = (root / 'go.mod').read_text().splitlines()
    sums = (root / 'go.sum').read_text().splitlines()
    need(f'replace {COMMON} => {MOD} {VERSION}' in lock and f'{MOD} {VERSION} {SUM}' in sums
         and f'{MOD} {VERSION}/go.mod {MOD_SUM}' in sums, 'common_lock_mismatch')
    need(all(summary.get(k) == v for k, v in {'common_commit': PIN, 'module': MOD, 'version': VERSION,
         'archive_sum': SUM, 'go_mod_sum': MOD_SUM, 'census_sha256': sha(template),
         'package': COMMON + '/parsers/dataField', 'selected_roots': ['TestComputeTokenIdentifier', 'TestExtractTokenAndNonce']}.items()),
         'common_receipt_mismatch')
    claim = summary.get(mode, {})
    extension = common_selector(root, common_selector_version)
    need(summary.get('f4_selector') == extension, 'common_f4_selector_receipt_mismatch')
    if extension is not None:
        need(type(claim.get('f4_test_exit')) is int and claim['f4_test_exit'] == 0, 'common_f4_test_failed')
    f3_extension = common_f3_selector(root, common_selector_version)
    need(summary.get('f3_selector') == f3_extension, 'common_f3_selector_receipt_mismatch')
    if f3_extension is not None:
        need(type(claim.get('f3_test_exit')) is int and claim['f3_test_exit'] == 0, 'common_f3_test_failed')
    f3_second_extension = common_f3_second_selector(root, common_selector_version)
    need(summary.get('f3_second_selector') == f3_second_extension, 'common_f3_second_selector_receipt_mismatch')
    if f3_second_extension is not None:
        need(type(claim.get('f3_second_test_exit')) is int and claim['f3_second_test_exit'] == 0, 'common_f3_second_test_failed')
    f3_third_extension = common_f3_third_selector(root, common_selector_version)
    need(summary.get('f3_third_selector') == f3_third_extension, 'common_f3_third_selector_receipt_mismatch')
    if f3_third_extension is not None:
        need(type(claim.get('f3_third_test_exit')) is int and claim['f3_third_test_exit'] == 0, 'common_f3_third_test_failed')
    groups = json.loads(template).get('supplemental_review', {}).get('groups', [])
    if groups:
        need(summary.get('selected_groups') == groups
             and claim.get('group_test_exits') == {g['label']: 0 for g in groups}
             and all(type(code) is int for code in claim['group_test_exits'].values()),
             'common_supplemental_receipt_mismatch')
    reviews = json.loads(template).get('package_reviews', [])
    if reviews:
        selected = [{k: r[k] for k in ('label', 'package', 'selector', 'names')} for r in reviews]
        need(summary.get('selected_packages') == selected
             and claim.get('package_test_exits') == {r['label']: 0 for r in reviews}
             and all(type(code) is int for code in claim['package_test_exits'].values()),
             'common_package_receipt_mismatch')
    raw = read(directory, mode + '.cover')
    need(claim.get('status') == 'measured' and type(claim.get('test_exit')) is int and claim['test_exit'] == 0
         and claim.get('profile_sha256') == sha(raw), 'common_mode_unbound')
    profile, digest = validated_report(directory, mode + '.report.json', mode + '.manifest.json', functions, raw, roster)
    check = tally(census(functions, roster), [profile])
    need(claim.get('statements') == check['complete_subset_statements'] and summary.get('expected_statements') == check['expected_statements'],
         'common_summary_count_mismatch')
    return profile, digest


def optional(load, supplied):
    if not supplied:
        return {}, {'status': 'not_supplied', 'profile_sha256': None}
    try:
        result, digest = load()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}, {'status': 'unavailable_or_invalid', 'profile_sha256': None}
    return result, {'status': 'bound_partial_diagnostic', 'profile_sha256': digest}


def build_report(root, subject, roster, node_template, common_template, selectors, normal, race_input, race_report, common, normal_direct=None, direct_normal=False, common_selector_version="base"):
    need(roster.get('schema') == 'standard-token-provisional-roster-v1', 'invalid_roster_schema')
    node, common_roster = roster['node'], roster['common']
    all_packages = node + common_roster
    need(len(node) == len(set(node)) and len(common_roster) == len(set(common_roster))
         and all(p == NODE or p.startswith(NODE + '/') for p in node)
         and all(p == COMMON or p.startswith(COMMON + '/') for p in common_roster), 'invalid_roster')
    nf = json.loads(node_template)['functions']
    cf = json.loads(common_template)['functions']
    expected = census(nf + cf, all_packages)
    verify_node_source(root, nf)
    profiles, inputs = {}, {}
    mixed, mixed_receipt = optional(lambda: normal_node(normal, nf, node), normal is not None)
    for mode in ('normal', 'race'):
        if mode == 'normal':
            if direct_normal:
                loader, supplied = lambda: direct_normal_node(normal_direct, subject, node_template, selectors, nf, node), normal_direct is not None
            else:
                loader, supplied = lambda: normal_node(normal, nf, node), normal is not None
        else:
            loader, supplied = lambda: race_node(race_input, race_report, subject, node_template, selectors, nf, node), race_input is not None and race_report is not None
        if mode == 'normal' and not direct_normal:
            profiles[mode, 'node'], inputs[mode + '_node'] = mixed, mixed_receipt
        else:
            profiles[mode, 'node'], inputs[mode + '_node'] = optional(loader, supplied)
        profiles[mode, 'common'], inputs[mode + '_common'] = optional(lambda: common_mode(common, mode, root, common_template, cf, common_roster, common_selector_version), common is not None)
    scoped = {mode: [{k: v for k, v in profiles[mode, 'node'].items() if package(k[0]) in node},
                     {k: v for k, v in profiles[mode, 'common'].items() if package(k[0]) in common_roster}]
              for mode in ('normal', 'race')}

    def stats(blocks, mode):
        return tally(blocks, scoped[mode])
    # The reviewed generated representations remain in the denominator.
    # Split counts from the same source-bound block map, never a second profile.
    partitions = {
        'generated': {k: v for k, v in expected.items() if k[0].endswith('.pb.go')},
        'handwritten': {k: v for k, v in expected.items() if not k[0].endswith('.pb.go')},
    }
    breakdown = {mode: {kind: stats(blocks, mode) for kind, blocks in partitions.items()}
                 for mode in ('normal', 'race')}
    rows = []
    for pkg in all_packages:
        blocks = {k: v for k, v in expected.items() if package(k[0]) == pkg}
        rows.append({'package': pkg, 'attribution': 'partial_reviewed_subset' if blocks else 'unreviewed',
                     'normal': stats(blocks, 'normal'), 'race': stats(blocks, 'race'),
                     'node_primary_mixed_normal': counts(mixed, pkg)})
    return {'schema': 'standard-token-diagnostic-v1', 'subject': subject, 'status': 'NOT_EVALUATED',
            'scope': 'provisional roster; attributed subset only; no threshold or qualification',
            'normal_measurement': 'direct_selected' if direct_normal else 'mixed_primary',
            'node_census_sha256': sha(node_template), 'common_census_sha256': sha(common_template),
            'inputs': inputs, 'packages': rows, 'reviewed_breakdown': breakdown, 'attributed_subset': {m: stats(expected, m) for m in ('normal', 'race')},
            'full_standard_token': {'expected_statements': None, 'covered_statements': None, 'percent': None},
            'full_common_module_profile': 'not_supplied'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--checkout', type=Path, required=True)
    parser.add_argument('--subject', required=True)
    for arg in ('normal-dir', 'race-input', 'race-report', 'common-dir'):
        parser.add_argument('--' + arg, default='')
    parser.add_argument('--normal-direct-dir', default='')
    parser.add_argument('--direct-normal', action='store_true')
    parser.add_argument('--selector-version', choices=('r28', 'r29', 'r30', 'r31', 'r32', 'r34', 'r35', 'r36', 'r37', 'r38', 'r40', 'r41', 'r42', 'r44', 'r45', 'r46', 'r47'), default='r28')
    parser.add_argument('--common-selector-version', choices=('base', 'f4-r1', 'f3-r33', 'f3-r39', 'f3-r43'), default='base')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = args.checkout.resolve()
    need(re.fullmatch(r'[a-f0-9]{40}', args.subject) is not None and subprocess.check_output(
        ['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip() == args.subject, 'checkout_subject_mismatch')
    d = root / '.github/coverage/ordinary'
    paths = [Path(x) if x else None for x in (args.normal_dir, args.race_input, args.race_report, args.common_dir)]
    if args.selector_version == 'r47':
        selectors, node = r47.read(root)
    else:
        selectors = (d / ('node-direct-race/selectors-' + args.selector_version + '.json')).read_bytes()
        node = (d / 'node-direct-r25.json').read_bytes()
    result = build_report(root, args.subject, json.loads((HERE / 'roster.json').read_bytes()),
                          node, (d / 'common-direct/census.json').read_bytes(), selectors, *paths,
                          normal_direct=Path(args.normal_direct_dir) if args.normal_direct_dir else None,
                          direct_normal=args.direct_normal, common_selector_version=args.common_selector_version)
    with args.output.open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')


if __name__ == '__main__':
    main()
