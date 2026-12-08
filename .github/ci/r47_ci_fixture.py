"""Test-scoped pins and toy bytes for the workflow shell readers."""
import hashlib
import json
import re
from pathlib import Path

ORDINARY = Path(__file__).resolve().parents[1] / "coverage/ordinary"


def install(ordinary):
    selectors = ordinary / "node-direct-race/selectors-r47.json"
    selectors.parent.mkdir(parents=True, exist_ok=True)
    census = ordinary / "node-direct-r47.json"
    census.write_bytes(b'{"functions":[]}')
    digest = hashlib.sha256(census.read_bytes()).hexdigest()
    selectors.write_text(json.dumps({"census_sha256": digest, "packages": []}))
    selector_pin = hashlib.sha256(selectors.read_bytes()).hexdigest()
    # Use the actual helper implementation with independently fixed test pins.
    code = (ORDINARY / "r47.py").read_text()
    code = re.sub(r"^SELECTOR_SHA256 = .*$", f"SELECTOR_SHA256 = {selector_pin!r}", code, flags=re.M)
    code = re.sub(r"^CENSUS_SHA256 = .*$", f"CENSUS_SHA256 = {digest!r}", code, flags=re.M)
    (ordinary / "r47.py").write_text(code)
    return census, selectors
