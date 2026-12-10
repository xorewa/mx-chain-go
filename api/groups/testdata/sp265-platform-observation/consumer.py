"""Independent read-only positive assertions on sealed experimental fixture bytes."""
import json
from pathlib import Path

directory = Path(__file__).parent
cases = (
    ("unknown-report", "UNKNOWN", "ASSET-34cd56", None, None, "2000"),
    ("available-empty", "AVAILABLE", "PUBLIC-12ab34", "18446744073709551615", [], None),
)
for name, availability, token, nonce, observations, reported in cases:
    raw = (directory / f"{name}.json").read_bytes()
    envelope = json.loads(raw)
    assert envelope["code"] == "successful" and envelope["error"] == ""
    data = envelope["data"]
    assert data["schemaVersion"] == "drwa-observation-v1"
    assert data["availability"] == availability
    assert data["subject"]["tokenId"] == token
    assert data["subject"]["tokenNonce"] == nonce
    assert data["observations"] == observations
    assert data["reportedAtMs"] == reported
    if nonce is not None:
        assert str(int(nonce)) == nonce
    assert json.dumps(envelope, separators=(",", ":"), ensure_ascii=True).encode() == raw
    print(f"{name} Python positive byte-exact PASS")

# All eight public schema kinds, only labelled limitations (not outcomes).
kinds = ("SUBMISSION", "PROVISIONAL_EXECUTION", "CANONICAL_FINALITY", "VALUE_SETTLEMENT",
         "VALUE_RETURN", "ECONOMIC_GAS_REFUND", "SOURCE_COMPLETION", "PREFLIGHT_ADVISORY")
raw = (directory / "all-kind-limitations.json").read_bytes()
envelope = json.loads(raw)
assert envelope["code"] == "successful" and envelope["error"] == ""
data = envelope["data"]
assert data["schemaVersion"] == "drwa-observation-v1" and data["availability"] == "AVAILABLE"
assert data["reportedAtMs"] is None
assert [(item["kind"], item["availability"]) for item in data["observations"]] == [
    (kind, label) for kind in kinds for label in ("UNKNOWN", "UNAVAILABLE")
]
for item in data["observations"]:
    assert item["state"] == item["availability"]
    assert item["subject"] == data["subject"]
    assert item["subject"]["tokenNonce"] == "18446744073709551615"
    assert all(item[key] is None for key in
               ("observationRef", "provenance", "finalityBasis", "values", "originalValues", "gasRefund"))
assert json.dumps(envelope, separators=(",", ":"), ensure_ascii=True).encode() == raw
print("all-kind-limitations Python 16/16 positive byte-exact PASS")

# Independent label-only data, not native outcome evidence or a producer.
raw = (directory / "reported-display-supplier.json").read_bytes()
envelope = json.loads(raw)
rows = envelope["data"]["observations"]
states = ("ACKNOWLEDGED", "SOURCE_ACCEPTED", "OBSERVED", "FINALIZED", "SETTLED",
          "GENERATED", "IN_TRANSIT", "CREDITED", "REPORTED", "COMPLETED", "ADVISORY",
          "INDETERMINATE", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNAVAILABLE")
assert tuple(row["state"] for row in rows) == states
assert rows[2]["provenance"]["producerVersion"] == "fixture-version"
assert rows[2]["provenance"]["asOfBlockNonce"] == "9007199254740993"
assert rows[4]["values"][0]["quantityAtomic"] == "1000000000000000000000000000000"
assert rows[4]["values"][1]["quantityAtomic"] == "0"
assert rows[5]["values"] == [] and rows[5]["originalValues"][0]["quantityAtomic"] == "1000000000000000000000000000000"
assert rows[8]["gasRefund"]["presentationClass"] == "INFORMATIONAL"
assert rows[8]["gasRefund"]["amountAtomic"] == "0" and rows[8]["gasRefund"]["gasUnits"] == "15"
assert tuple(row["availability"] for row in rows[12:]) == ("STALE", "MALFORMED", "CONFLICTING", "UNSUPPORTED")
assert json.dumps(envelope, separators=(",", ":"), ensure_ascii=True).encode() == raw
print("reported-display-supplier Python 16/16 byte-exact PASS")
