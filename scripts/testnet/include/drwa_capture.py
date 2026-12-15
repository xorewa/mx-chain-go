"""Read only the native V1 capture fields needed to bind an original role."""

import hashlib
import re


class CaptureRefusal(ValueError):
    pass


def _field(raw, offset):
    if offset >= len(raw) or raw[offset] != 0x0a:
        raise CaptureRefusal("malformed original V1 capture")
    offset += 1
    width, length = 0, 0
    while True:
        if offset >= len(raw) or width == 10:
            raise CaptureRefusal("malformed original V1 capture")
        byte = raw[offset]
        offset += 1
        length |= (byte & 0x7f) << (7 * width)
        width += 1
        if byte < 0x80:
            break
    if (length == 0 or length > len(raw) - offset or length.bit_length() > 64
            or (length.bit_length() + 6) // 7 != width):
        raise CaptureRefusal("malformed original V1 capture")
    return raw[offset:offset + length], offset + length


def original_role(raw, identity_sha256):
    if (type(identity_sha256) is not str or len(identity_sha256) != 64
            or any(c not in "0123456789abcdef" for c in identity_sha256)):
        raise CaptureRefusal("invalid original identity pin")
    fields, offset = [], 0
    for _ in range(7):
        field, offset = _field(raw, offset)
        fields.append(field)
    count_raw, role_raw = fields[3], fields[4]
    if (fields[0] != b"DRWA_ORIGINAL_GENERATION_PROVENANCE_V1"
            or hashlib.sha256(fields[1]).hexdigest() != identity_sha256
            or len(count_raw) != 4 or len(role_raw) != 4
            or len(fields[5]) != 32 or len(fields[6]) != 8):
        raise CaptureRefusal("original V1 capture identity or role is invalid")
    count, role = int.from_bytes(count_raw, "big"), int.from_bytes(role_raw, "big")
    if count == 0 or count == 0xffffffff or (role >= count and role != 0xffffffff):
        raise CaptureRefusal("original V1 capture role is invalid")
    if count + 1 > (len(raw) - offset) // 3:
        raise CaptureRefusal("original V1 capture headers are incomplete")
    for _ in range(count + 1):
        _, offset = _field(raw, offset)
    if offset != len(raw):
        raise CaptureRefusal("original V1 capture has extra fields")
    return role


def persisted_config_projection(raw):
    # The native go-toml reader accepts multiline inline tables here; remove
    # only the one original programme input table from the pinned member.
    lines = raw.decode("utf-8").splitlines(keepends=True)
    kept, skipping, found, rows = [], False, 0, 0
    for line in lines:
        header = re.match(r"^\s*(\[\[?[^\]]+\]\]?)\s*(?:#.*)?$", line)
        if header:
            name = header.group(1).strip("[]")
            if name == "GeneralSettings.DRWAInitialProgrammeInputs":
                skipping, found = True, found + 1
                continue
            skipping = False
        if skipping and re.match(r"^\s*Path\s*=", line):
            rows += 1
        if not skipping:
            kept.append(line)
    if found != 1 or rows != 1:
        raise CaptureRefusal("expected one explicit original programme input table")
    result = "".join(kept).encode("utf-8")
    if b"[[GeneralSettings.DRWAInitialProgrammeInputs]]" in result:
        raise CaptureRefusal("programme input remains in persisted config")
    return result
