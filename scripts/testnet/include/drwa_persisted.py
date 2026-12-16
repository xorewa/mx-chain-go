#!/usr/bin/env python3
"""Prepare a cold DRWA restart from an independently pinned original capture.

This offline tool never derives a provenance pin from the retained database.
The capture inventory digest is an input from the original-generation operator.
"""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import time
import tomllib


class Refusal(ValueError):
    pass


def require_native_history(roles):
    if (not isinstance(roles, list) or not roles or
            any(not isinstance(role, dict) or
                not isinstance(role.get("NativeHistory"), dict) or
                set(role["NativeHistory"]) != {"Bytes", "Entries"} or
                any(type(role["NativeHistory"][key]) is not int or role["NativeHistory"][key] <= 0
                    for key in ("Bytes", "Entries")) for role in roles)):
        raise Refusal("every role needs admitted NativeHistory Bytes and Entries")


_capture_spec = importlib.util.spec_from_file_location("drwa_capture", Path(__file__).with_name("drwa_capture.py"))
_capture = importlib.util.module_from_spec(_capture_spec)
_capture_spec.loader.exec_module(_capture)


def capture_original_role(raw, identity_pin):
    try:
        return _capture.original_role(raw, identity_pin)
    except _capture.CaptureRefusal as exc:
        raise Refusal(str(exc)) from exc


def writable_log_descriptors(proc):
    writers = set()
    for fd in (proc / "fd").iterdir():
        if not fd.name.isdecimal():
            continue
        try:
            before = os.stat(fd)
            flags_line = [line for line in (proc / "fdinfo" / fd.name).read_text().splitlines()
                          if line.startswith("flags:")]
            if len(flags_line) != 1 or not re.fullmatch(r"flags:\s*0[0-7]+", flags_line[0]):
                continue
            mode = int(flags_line[0].split(":", 1)[1].strip(), 8) & os.O_ACCMODE
            after = os.stat(fd)
            if (mode in (os.O_WRONLY, os.O_RDWR)
                    and (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino)):
                writers.add((before.st_dev, before.st_ino))
        except (OSError, ValueError):
            continue
    return writers


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pinned(path, expected, size=None):
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise Refusal("invalid independent SHA-256 pin")
    p = Path(path)
    if not p.is_absolute() or p.is_symlink() or not p.is_file():
        raise Refusal("pinned member is absent or noncanonical")
    raw = p.read_bytes()
    if digest(raw) != expected or (size is not None and len(raw) != size):
        raise Refusal("pinned member mismatch")
    return raw


def member(path, pin, size, actual_path=None):
    if type(path) is not str or type(pin) is not str or type(size) is not int or size <= 0:
        raise Refusal("invalid member")
    pinned(actual_path or path, pin, size)
    return {"Path": path, "SHA256": pin, "Bytes": size}


def config_without_programmes(raw):
    try:
        return _capture.persisted_config_projection(raw)
    except _capture.CaptureRefusal as exc:
        raise Refusal(str(exc)) from exc


def quote(value):
    if type(value) is not str:
        raise Refusal("invalid TOML string")
    return json.dumps(value, ensure_ascii=False)


def render_member(name, value):
    return (f"\n[{name}]\nPath = {quote(value['Path'])}\n"
            f"SHA256 = {quote(value['SHA256'])}\nBytes = {value['Bytes']}\n")


def live_role_log(proc_root, pid, node_binary, working_dir, anchor, log_path):
    if type(pid) is not int or pid <= 1:
        raise Refusal("invalid original role process")
    proc = proc_root / str(pid)
    try:
        image, expected = os.stat(proc / "exe"), os.stat(node_binary)
        argv = (proc / "cmdline").read_bytes().split(b"\0")
        argv = [os.fsdecode(value) for value in argv if value]
        actual_log = os.stat(log_path)
        writers = writable_log_descriptors(proc)
    except OSError as exc:
        raise Refusal("original role process or log writer unavailable") from exc
    if ((image.st_dev, image.st_ino) != (expected.st_dev, expected.st_ino)
            or argv.count("-working-directory") != 1
            or argv.index("-working-directory") + 1 >= len(argv)
            or argv[argv.index("-working-directory") + 1] != working_dir
            or argv.count("--drwa-startup-record") != 1
            or argv.index("--drwa-startup-record") + 1 >= len(argv)
            or argv[argv.index("--drwa-startup-record") + 1] != anchor
            or (actual_log.st_dev, actual_log.st_ino) not in writers):
        raise Refusal("native process does not own the selected role log")


def seal_receipts(anchor, role_logs_path, output, proc_root=Path("/proc"), state_root=None):
    match = re.fullmatch(r"([0-9a-f]{64}):([1-9][0-9]*):(/.*)", anchor)
    if match is None:
        raise Refusal("invalid original startup anchor")
    original_raw = pinned(match[3], match[1], int(match[2]))
    original = tomllib.loads(original_raw.decode("utf-8"))
    if original.get("Mode") != "original" or not original.get("Programmes"):
        raise Refusal("capture receipt has no original predecessor")
    if output.exists() or output.is_symlink():
        raise Refusal("capture inventory already exists")
    role_logs = (role_logs_path if type(role_logs_path) is dict
                 else json.loads(role_logs_path.read_bytes()))
    roles = original.get("Roles")
    require_native_history(roles)
    if (type(roles) is not list or not roles
            or any(type(role) is not dict or type(role.get("WorkingDirectory")) is not str for role in roles)
            or len({role["WorkingDirectory"] for role in roles}) != len(roles)):
        raise Refusal("original role-log roster mismatch")
    if (type(role_logs) is not dict or set(role_logs) != {"node_binary", "roles"}
            or type(role_logs["roles"]) is not dict
            or set(role_logs["roles"]) != {r["WorkingDirectory"] for r in roles}):
        raise Refusal("original role-log roster mismatch")
    release = original.get("Release")
    if type(release) is not dict:
        raise Refusal("original release binary pin missing")
    release_raw = pinned(release["Path"], release["SHA256"], release["Bytes"])
    executable = json.loads(release_raw)["binary_members"]["node"]
    node_binary = role_logs["node_binary"]
    pinned(node_binary, executable["binary_sha256"], executable["bytes"])
    captures = {}
    marker = "DRWA_ORIGINAL_GENERATION_CAPTURE_V1 "
    for role in roles:
        wd, db = role["WorkingDirectory"], role["OriginalDatabasePath"]
        selected = role_logs["roles"][wd]
        if type(selected) is not dict or set(selected) != {"path", "pid"}:
            raise Refusal("original role log selection missing")
        log_path = Path(selected["path"])
        selected_leaf = (state_root / Path(wd).name / "logs" if state_root is not None
                         else Path(wd) / "logs")
        if not log_path.is_relative_to(selected_leaf) or log_path.is_symlink() or not log_path.is_file():
            raise Refusal("role log is outside the selected writer leaf")
        live_role_log(proc_root, selected["pid"], node_binary, wd, anchor, log_path)
        log_bytes = log_path.read_bytes()
        receipts = []
        for line in log_bytes.decode("utf-8").splitlines():
            if marker in line:
                receipts.append(json.loads(line.split(marker, 1)[1]))
        if len(receipts) != 1:
            raise Refusal("expected exactly one native capture receipt per original role")
        receipt = receipts[0]
        if (type(receipt) is not dict or set(receipt) != {"schema", "startup_record_sha256",
                "original_identity_sha256", "original_role", "provenance_sha256", "provenance_bytes"}
                or receipt["schema"] != "drwa-original-capture-receipt-v1"
                or receipt["startup_record_sha256"] != match[1]
                or receipt["original_identity_sha256"] != original["Identity"]["SHA256"]
                or type(receipt["original_role"]) is not int
                or type(receipt["provenance_bytes"]) is not int
                or receipt["provenance_bytes"] <= 0
                or not re.fullmatch(r"[0-9a-f]{64}", receipt["provenance_sha256"])):
            raise Refusal("native capture receipt does not bind the original role")
        capture_path = str(Path(db) / "DRWA_NETWORK_IDENTITY_V1" /
                           "DRWA_ORIGINAL_GENERATION_PROVENANCE_V1")
        actual_capture = Path(capture_path)
        if state_root is not None:
            try:
                actual_capture = state_root / actual_capture.relative_to(Path(wd).parent)
            except ValueError as exc:
                raise Refusal("capture is outside the selected role state") from exc
        capture_raw = pinned(actual_capture, receipt["provenance_sha256"], receipt["provenance_bytes"])
        if receipt["original_role"] != capture_original_role(capture_raw, original["Identity"]["SHA256"]):
            raise Refusal("native capture receipt does not bind the original role")
        captures[wd] = {"Path": capture_path, "SHA256": receipt["provenance_sha256"],
                        "Bytes": receipt["provenance_bytes"], "Receipt": receipt,
                        "LogSnapshotSHA256": digest(log_bytes)}
    inventory = {"schema": "drwa-original-capture-pins-v1", "original_anchor": anchor,
                 "roles": captures}
    raw = (json.dumps(inventory, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    with output.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)
    print(digest(raw))


def seal_live(anchor, node_binary, output, timeout_seconds, proc_root=Path("/proc"), session_work=None):
    if timeout_seconds < 1 or timeout_seconds > 900:
        raise Refusal("invalid original capture wait")
    match = re.fullmatch(r"([0-9a-f]{64}):([1-9][0-9]*):(/.*)", anchor)
    if match is None:
        raise Refusal("invalid original startup anchor")
    original = tomllib.loads(pinned(match[3], match[1], int(match[2])).decode("utf-8"))
    original_roles = original["Roles"]
    require_native_history(original_roles)
    roles = {role["WorkingDirectory"] for role in original_roles}
    if len(roles) != len(original_roles):
        raise Refusal("original role-log roster mismatch")
    image = os.stat(node_binary)
    selected = {}
    until = time.monotonic() + timeout_seconds
    marker = b"DRWA_ORIGINAL_GENERATION_CAPTURE_V1 "
    while time.monotonic() < until:
        for entry in proc_root.iterdir():
            if not entry.name.isdecimal():
                continue
            try:
                proc_image = os.stat(entry / "exe")
                if (proc_image.st_dev, proc_image.st_ino) != (image.st_dev, image.st_ino):
                    continue
                argv = [os.fsdecode(v) for v in (entry / "cmdline").read_bytes().split(b"\0") if v]
                if argv.count("-working-directory") != 1 or argv.count("--drwa-startup-record") != 1:
                    continue
                wd = argv[argv.index("-working-directory") + 1]
                if wd not in roles or argv[argv.index("--drwa-startup-record") + 1] != anchor:
                    continue
                leaf = (session_work / "view-node_working_dirs" / Path(wd).name / "logs"
                        if session_work is not None else Path(wd) / "logs")
                if not leaf.is_dir():
                    continue
                descriptors = writable_log_descriptors(entry)
                for path in leaf.iterdir():
                    if path.is_symlink() or not path.is_file():
                        continue
                    info = path.stat()
                    if ((info.st_dev, info.st_ino) in descriptors and marker in path.read_bytes()):
                        candidate = {"path": str(path), "pid": int(entry.name)}
                        if wd in selected and selected[wd] != candidate:
                            raise Refusal("duplicate live original role log writer")
                        selected[wd] = candidate
            except (OSError, ValueError, IndexError):
                continue
        if set(selected) == roles:
            state_root = session_work / "view-node_working_dirs" if session_work is not None else None
            seal_receipts(anchor, {"node_binary": node_binary, "roles": selected}, output, proc_root, state_root)
            return
        time.sleep(0.1)
    raise Refusal("native original capture receipt missing before session ended")


def prepare(anchor, inventory_path, inventory_pin, output, state_root=None):
    match = re.fullmatch(r"([0-9a-f]{64}):([1-9][0-9]*):(/.*)", anchor)
    if match is None:
        raise Refusal("invalid original startup anchor")
    original_path = Path(match[3])
    original_raw = pinned(original_path, match[1], int(match[2]))
    original = tomllib.loads(original_raw.decode("utf-8"))
    if original.get("Mode") != "original" or not original.get("Programmes"):
        raise Refusal("predecessor is not an original startup")
    inventory_raw = pinned(inventory_path, inventory_pin)
    inventory = json.loads(inventory_raw)
    if (type(inventory) is not dict or set(inventory) != {"schema", "original_anchor", "roles"}
            or inventory["schema"] != "drwa-original-capture-pins-v1"
            or inventory["original_anchor"] != anchor or type(inventory["roles"]) is not dict):
        raise Refusal("capture inventory does not bind the predecessor")
    roles = original.get("Roles")
    require_native_history(roles)
    if (not isinstance(roles, list) or not roles or len(inventory["roles"]) != len(roles)
            or len({role["WorkingDirectory"] for role in roles}) != len(roles)):
        raise Refusal("capture role roster mismatch")
    record_dir = original_path.parent
    if output != record_dir / "drwa-startup-record-persisted.json":
        raise Refusal("persisted record must be beside its original anchor")
    if output.exists() or output.is_symlink():
        raise Refusal("persisted record already exists")
    new_configs = {}
    for role in roles:
        main = role["MainConfig"]
        path = main["Path"]
        if path not in new_configs:
            source = Path(path)
            if source.parent != record_dir or source.name not in ("config_validator.toml", "config_observer.toml"):
                raise Refusal("unexpected original role config")
            raw = pinned(path, main["SHA256"], main["Bytes"])
            target = source.with_name(source.stem + "_persisted.toml")
            content = config_without_programmes(raw)
            if target.is_symlink() or (target.exists() and target.read_bytes() != content):
                raise Refusal("persisted config conflicts with pinned projection")
            new_configs[path] = (target, content)
    text = original_raw.decode("utf-8")
    boundary = re.search(r"(?m)^\[\[Programmes\]\]\s*$", text)
    if boundary is None or "[[Roles]]" in text[:boundary.start()]:
        raise Refusal("unsupported original record order")
    prefix = text[:boundary.start()]
    for key in ("Mode", "OriginalReleaseWaitMilliseconds", "OriginalReleaseMaxBytes"):
        pattern = rf"(?m)^{key}\s*=\s*[^\n]+$"
        replacement = f'{key} = "persisted"' if key == "Mode" else f"{key} = 0"
        prefix, count = re.subn(pattern, replacement, prefix)
        if count != 1:
            raise Refusal("missing or ambiguous original field")
    rendered = prefix.rstrip() + render_member("Predecessor", {
        "Path": str(original_path), "SHA256": match[1], "Bytes": int(match[2])})
    for role in roles:
        wd, db = role["WorkingDirectory"], role["OriginalDatabasePath"]
        captured = inventory["roles"].get(wd)
        if type(captured) is not dict or set(captured) != {"Path", "SHA256", "Bytes", "Receipt", "LogSnapshotSHA256"}:
            raise Refusal("missing independently pinned role capture")
        receipt = captured["Receipt"]
        if (type(receipt) is not dict or set(receipt) != {"schema", "startup_record_sha256",
                "original_identity_sha256", "original_role", "provenance_sha256", "provenance_bytes"}
                or receipt["schema"] != "drwa-original-capture-receipt-v1"
                or receipt["startup_record_sha256"] != match[1]
                or receipt["original_identity_sha256"] != original["Identity"]["SHA256"]
                or type(receipt["original_role"]) is not int
                or receipt["provenance_sha256"] != captured["SHA256"]
                or receipt["provenance_bytes"] != captured["Bytes"]
                or type(captured["LogSnapshotSHA256"]) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", captured["LogSnapshotSHA256"])):
            raise Refusal("original native capture receipt missing or conflicting")
        expected_path = str(Path(db) / "DRWA_NETWORK_IDENTITY_V1" /
                            "DRWA_ORIGINAL_GENERATION_PROVENANCE_V1")
        if captured["Path"] != expected_path:
            raise Refusal("capture path does not match original role database")
        actual_capture = captured["Path"]
        if state_root is not None:
            original_roles_root = Path(wd).parent
            try:
                actual_capture = state_root / Path(captured["Path"]).relative_to(original_roles_root)
            except ValueError as exc:
                raise Refusal("capture is outside the selected role state") from exc
        provenance = member(captured["Path"], captured["SHA256"], captured["Bytes"], actual_capture)
        capture_raw = pinned(actual_capture, captured["SHA256"], captured["Bytes"])
        if receipt["original_role"] != capture_original_role(capture_raw, original["Identity"]["SHA256"]):
            raise Refusal("original native capture receipt missing or conflicting")
        target, config_raw = new_configs[role["MainConfig"]["Path"]]
        current = {"Path": str(target), "SHA256": digest(config_raw), "Bytes": len(config_raw)}
        rendered += f"\n[[Roles]]\nWorkingDirectory = {quote(wd)}\nOriginalDatabasePath = {quote(db)}\n"
        rendered += render_member("Roles.MainConfig", current)
        rendered += render_member("Roles.Provenance", provenance)
        history = role["NativeHistory"]
        rendered += f"\n[Roles.NativeHistory]\nBytes = {history['Bytes']}\nEntries = {history['Entries']}\n"
    parsed = tomllib.loads(rendered)
    if parsed["Mode"] != "persisted" or "Programmes" in parsed or parsed["Predecessor"]["SHA256"] != match[1]:
        raise Refusal("invalid persisted record projection")
    # No member is published before every input has passed its independent pin.
    for target, raw in new_configs.values():
        if target.exists():
            continue
        with target.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
    with output.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(rendered.encode("utf-8"))
    record_raw = output.read_bytes()
    print(f"{digest(record_raw)}:{len(record_raw)}:{output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    seal = commands.add_parser("seal-receipts")
    seal.add_argument("--original-anchor", required=True)
    seal.add_argument("--role-logs", type=Path, required=True)
    seal.add_argument("--output", type=Path, required=True)
    live = commands.add_parser("seal-live")
    live.add_argument("--original-anchor", required=True)
    live.add_argument("--node-binary", required=True)
    live.add_argument("--session-work", type=Path, required=True)
    live.add_argument("--output", type=Path, required=True)
    live.add_argument("--timeout-seconds", type=int, default=300)
    prepare_command = commands.add_parser("prepare")
    prepare_command.add_argument("--original-anchor", required=True)
    prepare_command.add_argument("--capture-inventory", type=Path, required=True)
    prepare_command.add_argument("--capture-inventory-sha256", required=True)
    prepare_command.add_argument("--output", type=Path, required=True)
    prepare_command.add_argument("--retained-state-root", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "seal-receipts":
            seal_receipts(args.original_anchor, args.role_logs, args.output)
        elif args.command == "seal-live":
            seal_live(args.original_anchor, args.node_binary, args.output, args.timeout_seconds,
                      session_work=args.session_work)
        else:
            prepare(args.original_anchor, args.capture_inventory, args.capture_inventory_sha256,
                    args.output, args.retained_state_root)
    except (Refusal, OSError, UnicodeError, ValueError, KeyError, TypeError) as exc:
        print(f"DRWA persisted preparation refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
