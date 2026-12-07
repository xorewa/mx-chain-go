"""Compare exact ordinary SDK projections to the native API fixture.

This is an offline fixture comparator, not a package selector or admission.
Exit 1 means an observed field differs. A field absent from a native SDK
representation is retained as not represented, never filled from expected.
"""
import json
from pathlib import Path
import sys

fixture = Path(sys.argv[1])
directory = Path(sys.argv[2])
data = json.loads(fixture.read_text())["data"]["config"]
expected = {
    "chain_id": data["erd_chain_id"],
    "gas_per_data_byte": data["erd_gas_per_data_byte"],
    "min_gas_limit": data["erd_min_gas_limit"],
    "min_gas_price": data["erd_min_gas_price"],
    "shards": data["erd_num_shards_without_meta"],
    "round_duration": data["erd_round_duration"],
    "genesis_timestamp": data["erd_start_time"],
    "rounds_per_epoch": data["erd_rounds_per_epoch"],
    "extra_gas_limit_guarded_tx": data["erd_extra_gas_limit_guarded_tx"],
    "gas_price_modifier": float(data["erd_gas_price_modifier"]),
}
base = set(expected) - {"rounds_per_epoch", "extra_gas_limit_guarded_tx", "gas_price_modifier"}
extended = base | {"rounds_per_epoch", "extra_gas_limit_guarded_tx"}
fields = {
    "go": extended,
    "rust": base,
    "python": set(expected),
    "ts16": set(expected),
    "ts15-registry": set(expected),
    "ts15-fork": set(expected),
}
results = {}
mismatches = 0
for name, supported in fields.items():
    actual = json.loads((directory / (name + ".projection.json")).read_text())
    if set(actual) != supported:
        raise ValueError(f"{name}: unexpected field set")
    errors = {
        key: {"expected": expected[key], "actual": actual[key]}
        for key in sorted(supported)
        if actual[key] != expected[key]
    }
    mismatches += len(errors)
    results[name] = {
        "matched": sorted(supported - set(errors)),
        "mismatched": errors,
        "not_represented": sorted(set(expected) - supported),
    }
print(json.dumps({"mismatched_fields": mismatches, "projections": results}, indent=2, sort_keys=True))
sys.exit(1 if mismatches else 0)
