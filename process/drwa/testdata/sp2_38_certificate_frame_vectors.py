#!/usr/bin/env python3
"""Second implementation of the EXPERIMENTAL registration certificate frame
(owner decision 59, option A). Written from the format's description only:
the frame is three length-delimited fields, each encoded as the byte 0x0a
(protobuf field 1, wire type 2), the field's length as a base-128 varint in
its shortest form, and the field's bytes. No product code is imported.
Usage: certificate_frame_vectors.py  (prints JSON)."""
import json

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

vectors = []
for name, fields in [
    ("three short certificates", [b"admission", b"possession", b"independent"]),
    ("lengths 1, 127 and 128 (one- and two-byte lengths)", [b"\x00", bytes(range(127)), bytes(range(128))]),
    ("a 300-byte first certificate", [bytes([i % 251 for i in range(300)]), b"\xff", b"\x0a\x00"]),
]:
    vectors.append({"name": name, "fields": [f.hex() for f in fields], "frame": frame(*fields).hex()})
print(json.dumps(vectors, indent=1))
