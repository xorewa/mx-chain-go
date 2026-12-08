"""Exact publication pins for the reviewed r47 successor (not a generator)."""
import hashlib
import json
import re

# Filled only when the independently verified external draft is published.
# An absent pin must never make a candidate self-authenticating.
SELECTOR_SHA256 = None
CENSUS_SHA256 = None


def read(root):
    directory = root / '.github/coverage/ordinary'
    values = []
    for name, pin in (('node-direct-race/selectors-r47.json', SELECTOR_SHA256),
                      ('node-direct-r47.json', CENSUS_SHA256)):
        if not isinstance(pin, str) or re.fullmatch(r'[0-9a-f]{64}', pin) is None:
            raise ValueError('r47_publication_pin_missing')
        path = directory / name
        if path.is_symlink() or not path.resolve().is_relative_to(directory.resolve()):
            raise ValueError('r47_publication_path_invalid')
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != pin:
            raise ValueError('r47_publication_digest_mismatch')
        values.append(raw)
    selector, census = values
    if json.loads(selector)['census_sha256'] != CENSUS_SHA256:
        raise ValueError('r47_selector_census_mismatch')
    return selector, census
