#!/usr/bin/env python3
"""Known answers of the EXPERIMENTAL open-effect accumulator forms (SP2-38,
setup half), computed outside the product: its own framing (the native Batch
encoding: one field 1, wire type 2, per item), BLAKE2b-256 and XOR.
Usage: python3 -I sp2_38_open_effect_vectors.py > sp2_38_open_effect_vectors.json
"""
import hashlib
import json

PREFIX = b"ELROND"
# The node's empty trie root (common.EmptyTrieHash): 32 zero bytes.
EMPTY_TRIE_HASH = bytes(32)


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
    out = bytearray()
    for f in fields:
        out += b"\x0a" + varint(len(f)) + f
    return bytes(out)


def h(data):
    return hashlib.blake2b(data, digest_size=32).digest()


def u64(n):
    return n.to_bytes(8, "big")


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def state(token, members):
    value = bytes(32)
    for effect, commitment in members:
        value = xor(value, h(frame(b"DRWA/OPEN_EFFECT_MEMBER/experimental1", token, effect, commitment)))
    count = len(members)
    # Owner decision entry 77 (D): a non-empty set has no root; none is given.
    root = EMPTY_TRIE_HASH if count == 0 else b""
    return {
        "count": count,
        "key": (PREFIX + b"DRWA@openEffects@" + frame(token)).hex(),
        "record": frame(b"DRWA/OPEN_EFFECTS/experimental1", token, u64(count), value).hex(),
        "root": root.hex(),
        "members": [
            {"effect": e.hex(), "commitment": c.hex(),
             "key": (PREFIX + b"DRWA@openEffects@member@" + h(frame(token, e))).hex()}
            for e, c in members
        ],
    }


def main():
    token = b"TOKEN-abcdef"
    a = (h(b"effect a"), h(b"commitment a"))
    b = (h(b"effect b"), h(b"commitment b"))
    c = (b"\x01", h(b"commitment c"))
    steps = [[], [a], [a, b], [a, b, c], [b, c], [c], []]
    quiescence = {}
    binding = frame(b"SETUP_LIFECYCLE", h(b"instance"), h(b"ceb"), b"DRWAQuiescenceAck", token, u64(1), h(b"target"),
                    h(b"dependencies"), h(b"set"), frame(b"\x00\x00\x00\x00"), frame(token, u64(1), h(b"ceb")), h(b"predecessor"))
    for shard in (0, 2):
        quiescence[str(shard)] = {
            "key": (PREFIX + b"DRWA@setupQuiescenceState@" + h(binding)).hex(),
            "value": h(frame(binding, shard.to_bytes(4, "big"), token, u64(1), u64(0), EMPTY_TRIE_HASH)).hex(),
        }
    print(json.dumps({"token": token.decode(), "steps": [state(token, m) for m in steps],
                      "quiescence_binding": binding.hex(), "quiescence": quiescence}, indent=1))


if __name__ == "__main__":
    main()
