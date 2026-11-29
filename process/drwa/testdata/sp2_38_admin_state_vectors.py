#!/usr/bin/env python3
"""Second implementation of the two EXPERIMENTAL token-admin forms of SP2-38
(the genesis CEB's token_admin_role_bindings and
expected_token_admin_state_hash; Part A L2576-2578, L2652-2661). Written from
the forms' description only; no product code is imported.

A frame is its fields in order, each as the byte 0x0a, the field's length as
a shortest-form base-128 varint, and the field's bytes.

role bindings = frame(tag_b, frame(entry...)), entry = frame(role,
frame(address...)); roles strictly ascending bytewise, addresses 32 bytes,
strictly ascending.

state hash = BLAKE2b-256(frame(tag_s, token, epoch as 8 bytes big-endian,
manager, token type, "TERMINAL_SAFE_V1", twelve flag bytes, role bindings
bytes, execution shards as 4 bytes big-endian)).

Usage: sp2_38_admin_state_vectors.py  (prints JSON)."""
import hashlib, json

TAG_B = b"DRWA/TOKEN_ADMIN_ROLE_BINDINGS/experimental1"
TAG_S = b"DRWA/TOKEN_ADMIN_STATE/experimental1"

def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)

def frame(*fields):
    return b"".join(b"\x0a" + varint(len(f)) + f for f in fields)

def bindings(entries):
    return frame(TAG_B, frame(*[frame(role, frame(*sorted(holders))) for role, holders in sorted(entries.items())]))

def state_hash(token, epoch, manager, token_type, flags, b, shards):
    return hashlib.blake2b(frame(TAG_S, token, epoch.to_bytes(8, "big"), manager, token_type, b"TERMINAL_SAFE_V1", bytes(flags), b,
                                 shards.to_bytes(4, "big")), digest_size=32).digest()

origin, holder, third = bytes([7]) * 32, bytes([9]) * 32, bytes([10]) * 32
manager = bytes.fromhex("000000000000000000010000000000000000000000000000000000000007ffff")
# The first three use the manager-property bits Part A L2279-2282 fixes for the
# retained profile: canAddSpecialRoles true and every other property false
# (canUpgrade false is the owner's conditional selection, L2282-2283); the two
# stop states false. The fourth and fifth are SERIALIZATION ONLY: they set bits
# that are not an admissible TERMINAL_SAFE_V1 profile.
PROFILE = [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]
cases = [
    ("fungible, supply roles at the origin, one property role with two holders", b"TOKEN-abcdef", 1, b"FungibleESDT", PROFILE,
     {b"ESDTRoleLocalBurn": [origin], b"ESDTRoleLocalMint": [origin], b"ESDTRoleNFTAddQuantity": [origin], b"ESDTRoleSetNewURI": [holder, third]}, 3),
    ("semi-fungible, create role at the origin, one shard", b"REGUL-0a1b2c", 2, b"SemiFungibleESDT", PROFILE,
     {b"ESDTRoleNFTCreate": [origin]}, 1),
    ("a single role with a single holder, 255 shards, the largest epoch", b"ONE-ffffff", 2 ** 64 - 1, b"MetaESDT", PROFILE,
     {b"ESDTRoleNFTUpdateAttributes": [holder]}, 255),
    ("SERIALIZATION ONLY, not an admissible manager profile: flag pattern A", b"BITS-000000", 7,
     b"NonFungibleESDTv2", [1, 0, 1, 0, 1, 0, 1, 1, 0, 1, 1, 1], {b"ESDTRoleNFTCreate": [origin]}, 3),
    ("SERIALIZATION ONLY, not an admissible manager profile: flag pattern B, the complement of A", b"BITS-111111", 7,
     b"NonFungibleESDTv2", [0, 1, 0, 1, 0, 1, 0, 0, 1, 0, 0, 0], {b"ESDTRoleNFTCreate": [origin]}, 3),
]
# Across the five vectors every one of the twelve flag positions is true at
# least once and false at least once (patterns A and B are complements).
vectors = []
for name, token, epoch, token_type, flags, entries, shards in cases:
    b = bindings(entries)
    vectors.append({"name": name, "admissible_profile": list(flags) == PROFILE, "token": token.decode(), "epoch": str(epoch), "manager": manager.hex(), "token_type": token_type.decode(),
                    "flags": bytes(flags).hex(), "shards": shards,
                    "entries": [{"role": r.decode(), "holders": [h.hex() for h in sorted(hs)]} for r, hs in sorted(entries.items())],
                    "role_bindings": b.hex(), "state_hash": state_hash(token, epoch, manager, token_type, flags, b, shards).hex()})
print(json.dumps(vectors, indent=1))
