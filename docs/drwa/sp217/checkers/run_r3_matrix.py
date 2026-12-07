#!/usr/bin/env python3
"""Run one SP2-17 r3 slice matrix. Standard library only; no network.

Usage: python3 -I -B run_r3_matrix.py --root PROGRAMME_ROOT --slice N --out DIR

Reads sp2_17_sliceN_r3_cases.json next to this file. Two parts:
1. retained_reproduction: every retained run whose recorded checker_sha256 equals
   the retained checker hash is replayed with the r3 checker and WITHOUT --r3.
   The deterministic output must equal the retained output (volatile keys
   ignored). This shows the r3 extension leaves the retained relation unchanged.
2. runs: the r3 healthy and fault runs. Each run states its expected exit and
   status; a fault run must also report its target assertion.
Writes DIR/sN_retained_reproduction.jsonl, DIR/sN_r3_runs.jsonl and
DIR/sN_summary_<part>.json. Exit 0 only when every expectation holds.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
VOLATILE = {'checker_sha256', 'arguments', 'seconds_elapsed', 'elapsed_seconds', 'seconds'}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def strip(obj, new_keys):
    if isinstance(obj, dict):
        return {k: strip(v, new_keys) for k, v in obj.items() if k not in VOLATILE and k not in new_keys}
    if isinstance(obj, list):
        return [strip(v, new_keys) for v in obj]
    return obj


def run(argv, cwd, timeout):
    start = time.monotonic()
    proc = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return proc, time.monotonic() - start


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', required=True)
    p.add_argument('--slice', type=int, required=True)
    p.add_argument('--out', required=True)
    p.add_argument('--part', choices=('all', 'retained', 'runs'), default='all')
    args = p.parse_args()
    root = Path(args.root).resolve()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    cases_path = HERE / f'sp2_17_slice{args.slice}_r3_cases.json'
    cases = json.loads(cases_path.read_text())
    checker = HERE / cases['r3_checker']
    py = sys.executable
    summary = {'slice': args.slice, 'r3_checker': cases['r3_checker'], 'r3_checker_sha256': sha(checker),
               'cases_sha256': sha(cases_path), 'runner_sha256': sha(__file__), 'python': sys.version.split()[0]}
    failures = []

    if args.part in ('all', 'retained'):
        rr = cases['retained_reproduction']
        retained_sha = rr['retained_checker_sha256']
        retained_path = str(root / rr['retained_checker'])
        records = []
        for log in rr['logs']:
            for line in (root / log).read_text().splitlines():
                entry = json.loads(line)
                try:
                    old = json.loads(entry['stdout'])
                except (ValueError, KeyError):
                    continue
                if old.get('checker_sha256') != retained_sha:
                    continue
                argv = list(entry['argv'])
                at = [i for i, a in enumerate(argv) if os.path.realpath(a) == os.path.realpath(retained_path)]
                if len(at) != 1:
                    raise SystemExit(f'retained checker not found once in argv: {log}')
                argv[at[0]] = str(checker)
                argv[0] = py
                proc, secs = run(argv, str(root), 1000)
                try:
                    new = json.loads(proc.stdout)
                except ValueError:
                    new = {'unparsed_stdout': proc.stdout[-2000:]}
                new_keys = set(new) - set(old)
                time_bounded = 'CUTOFF_TIME' in str(old.get('status')) or old.get('reason', '').startswith('time cap')
                if time_bounded:
                    same = new.get('status') == old.get('status')
                else:
                    same = strip(new, new_keys) == strip(old, set())
                # A slice may declare a deliberate r3 exit-code correction for a status
                # (for example COUNTEREXAMPLE exit 1 where the retained checker exited 0).
                want_exit = rr.get('exit_map', {}).get(str(old.get('status')), entry.get('exit'))
                rec = {'log': log, 'case': entry.get('case') or entry.get('name'), 'retained_exit': entry.get('exit'),
                       'expected_exit': want_exit, 'exit': proc.returncode, 'status': new.get('status'), 'retained_status': old.get('status'),
                       'states': new.get('states'), 'edges': new.get('edges'), 'seconds': round(secs, 3),
                       'time_bounded_status_only': time_bounded, 'equal': same and proc.returncode == want_exit}
                if not rec['equal']:
                    rec['stderr'] = proc.stderr[-2000:]
                    failures.append({'part': 'retained', 'case': rec['case']})
                records.append(rec)
        with open(out / f's{args.slice}_retained_reproduction.jsonl', 'w') as fh:
            for rec in records:
                fh.write(json.dumps(rec, sort_keys=True) + '\n')
        summary['retained_reproduction'] = {'replayed': len(records), 'equal': sum(r['equal'] for r in records),
                                            'seconds': round(sum(r['seconds'] for r in records), 1)}

    if args.part in ('all', 'runs'):
        records = []
        for spec in cases['runs']:
            argv = [py, '-I', '-B', str(checker)]
            for a in spec['argv']:
                if a == '@CASES':
                    argv.append(str(cases_path))
                elif a.startswith('@ROOT/'):
                    argv.append(str(root / a[len('@ROOT/'):]))
                else:
                    argv.append(a)
            proc, secs = run(argv, str(root), 1000)
            try:
                result = json.loads(proc.stdout)
            except ValueError:
                result = {'unparsed_stdout': proc.stdout[-2000:]}
            status = result.get('status')
            reported = set(result.get('assertions') or [])
            witness = result.get('witness') or {}
            reported |= set(witness.get('assertions') or [])
            ok = proc.returncode == spec['expect_exit'] and status == spec['expect_status']
            if spec.get('target_assertion'):
                ok = ok and spec['target_assertion'] in reported
            rec = {'name': spec['name'], 'class': spec.get('class'), 'fault': spec.get('fault', 'none'),
                   'target_assertion': spec.get('target_assertion'), 'exit': proc.returncode, 'status': status,
                   'reported_assertions': sorted(reported), 'states': result.get('states'),
                   'edges': result.get('edges'), 'rows': result.get('rows') or result.get('cases'),
                   'checker_seconds': result.get('seconds_elapsed', result.get('elapsed_seconds', result.get('seconds'))),
                   'wall_seconds': round(secs, 3), 'argv_tail': spec['argv'], 'ok': ok}
            if not ok:
                rec['stdout_tail'] = proc.stdout[-3000:]
                rec['stderr_tail'] = proc.stderr[-3000:]
                failures.append({'part': 'runs', 'name': spec['name']})
            records.append(rec)
        with open(out / f's{args.slice}_r3_runs.jsonl', 'w') as fh:
            for rec in records:
                fh.write(json.dumps(rec, sort_keys=True) + '\n')
        summary['r3_runs'] = {'total': len(records), 'ok': sum(r['ok'] for r in records),
                              'healthy': sum(1 for r in records if r['fault'] == 'none'),
                              'fault_runs': sum(1 for r in records if r['fault'] != 'none'),
                              'wall_seconds': round(sum(r['wall_seconds'] for r in records), 1)}
    summary['failures'] = failures
    (out / f's{args.slice}_summary_{args.part}.json').write_text(json.dumps(summary, indent=2, sort_keys=True) + '\n')
    print(json.dumps(summary, sort_keys=True))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
