"""Install the signed X42 sample launcher in a sealed X40 SAMPLE package and reseal it."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

from x42_sample_launch_patch import ORIGINAL_SHA256, patched

BUILDER_SHA256 = '850573a67d14670c34c40ff58cee16ccfc4709c6762a45c668a8f6b9cb79f26c'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('package', type=Path)
    parser.add_argument('x40_builder', type=Path)
    args = parser.parse_args()
    package = args.package.resolve()
    source = args.x40_builder.resolve()
    if hashlib.sha256(source.read_bytes()).hexdigest() != BUILDER_SHA256:
        raise ValueError('X40 builder digest differs')
    spec = importlib.util.spec_from_file_location('x40_pinned_package_builder', source)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    builder.check_sums(package, 'SHA256SUMS')
    builder.check_sums(package, 'CONFIG-SHA256SUMS')
    manifest = builder.load(package / 'manifest.json')
    if manifest.get('sample_only') is not True or manifest.get('genesis_rule') != 'explicit sample genesis; never submit':
        raise ValueError('launcher installation requires sealed SAMPLE package')
    launcher = package / 'operator/launch.py'
    original = launcher.read_bytes()
    replacement = patched(original)
    prior_seal = builder.digest(package / 'SHA256SUMS')
    launcher.write_bytes(replacement)
    files = sorted(path for path in package.rglob('*') if path.is_file()
                   and path.name not in ('SHA256SUMS', 'CONFIG-SHA256SUMS'))

    def entries(paths):
        lines = []
        for path in paths:
            if path.is_symlink():
                raise ValueError('symlink in sealed package')
            lines.append(f'{builder.digest(path)}  ./{path.relative_to(package)}\n')
        return ''.join(lines)

    config = package / 'node/config'
    config_dirs = (config, package / 'seed/config', package / 'keys')
    config_sums = package / 'CONFIG-SHA256SUMS'
    config_sums.write_text(entries(path for path in files if any(path.is_relative_to(d) for d in config_dirs)))
    seal = package / 'SHA256SUMS'
    seal.write_text(entries(sorted([*files, config_sums])))
    builder.check_sums(package, 'SHA256SUMS')
    builder.check_sums(package, 'CONFIG-SHA256SUMS')
    print(json.dumps({'previous_package_seal': prior_seal,
                      'new_package_seal': builder.digest(seal),
                      'original_launcher_sha256': ORIGINAL_SHA256,
                      'sample_launcher_sha256': hashlib.sha256(replacement).hexdigest(),
                      'genesis_unix_seconds': manifest['genesis_unix_seconds']}))


if __name__ == '__main__':
    main()
