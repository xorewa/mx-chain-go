"""Patch the pinned X40 launcher with a sealed SAMPLE-only admission clock input."""
import argparse
import hashlib
from pathlib import Path

ORIGINAL_SHA256 = 'af100b2ad27346e4ff5d693e90b02c56c6bad2dfb735d00e4fbd3934ef5d8622'


def replace_once(source, before, after):
    if source.count(before) != 1:
        raise ValueError('pinned X40 launcher shape differs')
    return source.replace(before, after)


def patched(source):
    if hashlib.sha256(source).hexdigest() != ORIGINAL_SHA256:
        raise ValueError('pinned X40 launcher digest differs')
    text = source.decode('utf-8')
    text = replace_once(text,
        'def listener_snapshot():\n',
        '''def launch_admission(man, dry, sample_admission_unix_seconds=None, clock=time.time):
    # This input changes only the outer launch-window comparison. Inner node
    # processes and all later recovery/comparison timing keep the real clock.
    if sample_admission_unix_seconds is not None:
        if dry or man.get("sample_only") is not True or man.get("genesis_rule") != "explicit sample genesis; never submit":
            raise RuntimeError("sample admission time requires sealed SAMPLE launch package")
        if type(sample_admission_unix_seconds) is not int or sample_admission_unix_seconds <= 0:
            raise RuntimeError("sample admission time must be a positive Unix second")
        clock = lambda: sample_admission_unix_seconds
    if not dry:
        seconds = man["genesis_unix_seconds"] - clock()
        if not 45 <= seconds <= 150:
            raise RuntimeError("genesis must be 45–150 seconds ahead when the launch begins")


def listener_snapshot():
''')
    text = replace_once(text,
        'def outer(run, seal, man, dry):\n',
        'def outer(run, seal, man, dry, sample_admission_unix_seconds=None, admission_clock=time.time):\n')
    text = replace_once(text,
        '''    if not dry:
        seconds = man["genesis_unix_seconds"]-time.time()
        if not 45 <= seconds <= 150:
            raise RuntimeError("genesis must be 45–150 seconds ahead when the launch begins")
''',
        '''    launch_admission(man, dry, sample_admission_unix_seconds, admission_clock)
''')
    text = replace_once(text,
        '    parser.add_argument("seal", nargs="?")\n',
        '    parser.add_argument("seal", nargs="?")\n    parser.add_argument("--sample-admission-unix-seconds", type=int)\n')
    text = replace_once(text,
        '''    if args.mode == "inner":
        inner(args.run, man)
''',
        '''    if args.mode == "inner":
        if args.sample_admission_unix_seconds is not None:
            parser.error("sample admission time is an outer launch input only")
        inner(args.run, man)
''')
    text = replace_once(text,
        '        outer(args.run, args.seal, man, args.mode == "mount-preflight")\n',
        '        outer(args.run, args.seal, man, args.mode == "mount-preflight", args.sample_admission_unix_seconds)\n')
    return text.encode('utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('original', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    output = patched(args.original.read_bytes())
    if args.output.exists():
        raise ValueError('output already exists')
    args.output.write_bytes(output)
    print(hashlib.sha256(output).hexdigest())


if __name__ == '__main__':
    main()
