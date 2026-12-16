#!/usr/bin/env python3
"""Offline seal and separately admitted loopback cold-session view.

The original session is run by the pinned deploy supervisor. Its clean stop
and role state are inputs; this tool never creates an original grant.
"""

import argparse
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tomllib


class Refusal(ValueError):
    pass


_capture_spec = importlib.util.spec_from_file_location("drwa_capture", Path(__file__).with_name("drwa_capture.py"))
_capture = importlib.util.module_from_spec(_capture_spec)
_capture_spec.loader.exec_module(_capture)


def capture_original_role(raw, identity_pin):
    try:
        return _capture.original_role(raw, identity_pin)
    except _capture.CaptureRefusal as exc:
        raise Refusal(str(exc)) from exc


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def exact(path, pin):
    if len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin):
        raise Refusal("invalid selected SHA-256")
    p = Path(path)
    if not p.is_absolute() or p.is_symlink() or not p.is_file():
        raise Refusal("selected file is absent or noncanonical")
    raw = p.read_bytes()
    if sha(raw) != pin:
        raise Refusal("selected file digest mismatch")
    return raw


def clean_result(work, manifest_pin, manifest):
    command = json.loads((work / "COMMAND.json").read_bytes())
    if command.get("manifest", {}).get("sha256") != manifest_pin:
        raise Refusal("prior session used another manifest")
    result = json.loads((work / "out/RESULT.json").read_bytes())
    steps = result.get("results")
    if (not isinstance(steps, list) or not any(r.get("name") == "start" and r.get("exit") == 0 for r in steps)
            or not any(r.get("name") == "shutdown" and r.get("exit") == 0 for r in steps)
            or any(r.get("exit") != 0 for r in steps)):
        raise Refusal("prior session has no clean start and shutdown")
    if command.get("mode") != "cold":
        issued = json.loads((work / "out/PUBLISHER.json").read_bytes()).get("issued", {})
        if result.get("start_inside_window") is not True or set(issued) != {r["id"] for r in manifest["roles"]}:
            raise Refusal("prior original window or role-grant publication unproved")
    if (work / "out/COLD_RESULT.json").exists():
        cold = json.loads((work / "out/COLD_RESULT.json").read_bytes())
        if cold.get("bwrap_exit") != 0:
            raise Refusal("prior cold session did not exit cleanly")


def files(root):
    found = {}
    for base, dirs, names in os.walk(root, followlinks=False):
        for name in dirs + names:
            path = Path(base) / name
            mode = path.lstat().st_mode
            if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                raise Refusal("nonregular package or state member")
            if stat.S_ISREG(mode):
                found[path.relative_to(root).as_posix()] = path
    return found


def git_object(kind, raw):
    return hashlib.sha1(kind.encode() + b" " + str(len(raw)).encode() + b"\0" + raw).digest()


def selected_source_tree(root):
    entries = []
    for path in root.iterdir():
        mode = path.lstat().st_mode
        name = os.fsencode(path.name)
        if stat.S_ISDIR(mode):
            prefix, object_id = b"40000", selected_source_tree(path)
        elif stat.S_ISLNK(mode):
            prefix, object_id = b"120000", git_object("blob", os.fsencode(os.readlink(path)))
        elif stat.S_ISREG(mode):
            prefix = b"100755" if mode & 0o111 else b"100644"
            object_id = git_object("blob", path.read_bytes())
        else:
            raise Refusal("selected node source has a non-Git member")
        entries.append((name + (b"/" if prefix == b"40000" else b""),
                        prefix + b" " + name + b"\0" + object_id))
    return git_object("tree", b"".join(value for _, value in sorted(entries)))


def package_identity(package, view):
    source = files(package)
    state = files(view)
    source = {k: v for k, v in source.items() if not k.startswith("node_working_dirs/")}
    if not all(k.startswith("node_working_dirs/") for k in state):
        # The view itself represents the contents of node_working_dirs.
        state = {"node_working_dirs/" + k: v for k, v in state.items()}
    if set(source) & set(state):
        raise Refusal("static package overlaps retained role state")
    combined = source | state
    outer = hashlib.sha256()
    for relative in sorted(combined, key=os.fsencode):
        path = combined[relative]
        inner = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                inner.update(chunk)
        outer.update(inner.hexdigest().encode() + b"  ./" + os.fsencode(relative) + b"\0")
    return outer.hexdigest()


def role_status_urls(roles):
    selected = {}
    for role in roles:
        args = role["argv"]
        if args.count("-rest-api-interface") != 1 or args.index("-rest-api-interface") + 1 >= len(args):
            raise Refusal("selected role has no exact REST interface")
        address = args[args.index("-rest-api-interface") + 1]
        if not address.startswith("127.0.0.1:") or not address.removeprefix("127.0.0.1:").isdigit():
            raise Refusal("selected role REST interface is not loopback")
        port = int(address.removeprefix("127.0.0.1:"))
        if port < 1 or port > 65535 or role["id"] in selected or "http://" + address + "/node/status" in selected.values():
            raise Refusal("selected role REST interface is invalid or duplicated")
        selected[role["id"]] = "http://" + address + "/node/status"
    return selected


def selected_tmux_wrapper(manifest, package):
    selected = manifest["frozen_operator"]["members"]["launch_startup_view.py"]
    source = package.parent / "operator/launch_startup_view.py"
    raw = exact(source, selected["sha256"])
    if len(raw) != selected["bytes"]:
        raise Refusal("selected pane operator length changed")
    for statement in ast.parse(raw).body:
        if (isinstance(statement, ast.Assign) and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Name)
                and statement.targets[0].id == "STABLE_PANE_TMUX"
                and isinstance(statement.value, ast.Constant)
                and isinstance(statement.value.value, str)):
            wrapper = statement.value.value
            if wrapper.startswith("#!/bin/bash\n") and "DRWA_TMUX_PANE_STATE" in wrapper:
                return wrapper
    raise Refusal("selected stable pane operator unavailable")


def selected_original(manifest, manifest_pin, package):
    if Path(manifest["package_root"]) != package:
        raise Refusal("package root changed")
    members = manifest["members"]
    allowed = {"node/config/config_validator_persisted.toml",
               "node/config/config_observer_persisted.toml",
               "node/config/drwa-startup-record-persisted.json"}
    source = files(package)
    source = {k: v for k, v in source.items() if not k.startswith("node_working_dirs/")}
    if set(source) != set(members) | allowed:
        raise Refusal("package members differ from original plus cold projection")
    for relative, pinned in members.items():
        path = package / relative
        if path.stat().st_size != pinned["bytes"] or sha(path.read_bytes()) != pinned["sha256"]:
            raise Refusal("original static package member changed")
    selected_tree = manifest["node"]["tree"]
    if ("node_build_selection" in manifest
            and manifest["node_build_selection"]["node"]["tree"] != selected_tree):
        raise Refusal("selected tagged node source differs from original source")
    if (not isinstance(selected_tree, str) or len(selected_tree) != 40
            or selected_source_tree(package.parent / "pinned/node-source").hex() != selected_tree):
        raise Refusal("selected node source differs from original Git tree")
    selected_tmux_wrapper(manifest, package)
    if sha(Path(manifest["operator_env"]["NATIVE_DRWA_STARTUP_RECORD"].split(":", 2)[2]).read_bytes()) != \
            manifest["operator_env"]["NATIVE_DRWA_STARTUP_RECORD"].split(":", 2)[0]:
        raise Refusal("original startup predecessor changed")


def selected_role_bindings(manifest, package, inventory, anchor, state_root):
    original_anchor = manifest["operator_env"]["NATIVE_DRWA_STARTUP_RECORD"]
    original_record = tomllib.loads(exact(original_anchor.split(":", 2)[2],
                                         original_anchor.split(":", 2)[0]).decode())
    if (type(inventory) is not dict or inventory.get("schema") != "drwa-original-capture-pins-v1"
            or inventory.get("original_anchor") != original_anchor):
        raise Refusal("capture inventory belongs to another original session")
    parts = anchor.split(":", 2)
    if len(parts) != 3:
        raise Refusal("invalid persisted anchor")
    record_path = package / "node/config/drwa-startup-record-persisted.json"
    if Path(parts[2]) != record_path or len(exact(record_path, parts[0])) != int(parts[1]):
        raise Refusal("persisted startup record changed")
    record = tomllib.loads(record_path.read_text())
    if (record.get("Mode") != "persisted" or record["Predecessor"] != {
            "Path": original_anchor.split(":", 2)[2],
            "SHA256": original_anchor.split(":", 2)[0],
            "Bytes": int(original_anchor.split(":", 2)[1])}):
        raise Refusal("persisted predecessor is not the selected original")
    role_by_wd = {r["WorkingDirectory"]: r for r in record["Roles"]}
    original_by_wd = {r["WorkingDirectory"]: r for r in original_record["Roles"]}
    if (len(role_by_wd) != len(record["Roles"])
            or len(original_by_wd) != len(original_record["Roles"])
            or set(role_by_wd) != set(original_by_wd)
            or set(inventory["roles"]) != set(original_by_wd)
            or set(role_by_wd) !=
            {r["argv"][r["argv"].index("-working-directory") + 1] for r in manifest["roles"]}):
        raise Refusal("persisted role roster changed")
    for wd, role in role_by_wd.items():
        original_role = original_by_wd[wd]
        for selected_role in (role, original_role):
            history = selected_role.get("NativeHistory")
            if (not isinstance(history, dict) or set(history) != {"Bytes", "Entries"} or
                    any(type(history[key]) is not int or history[key] <= 0 for key in ("Bytes", "Entries"))):
                raise Refusal("every cold role needs admitted NativeHistory Bytes and Entries")
        if (role["OriginalDatabasePath"] != original_role["OriginalDatabasePath"]
                or role["NativeHistory"] != original_role["NativeHistory"]):
            raise Refusal("persisted role differs from selected original")
        member = inventory["roles"].get(wd)
        if not member or role["Provenance"] != {k: member[k] for k in ("Path", "SHA256", "Bytes")}:
            raise Refusal("persisted role provenance differs from original receipt")
        receipt = member.get("Receipt")
        if (not isinstance(receipt, dict) or set(receipt) != {"schema", "startup_record_sha256",
                "original_identity_sha256", "original_role", "provenance_sha256", "provenance_bytes"}
                or receipt.get("schema") != "drwa-original-capture-receipt-v1"
                or receipt.get("startup_record_sha256") != original_anchor.split(":", 1)[0]
                or receipt.get("original_identity_sha256") != original_record["Identity"]["SHA256"]
                or type(receipt.get("original_role")) is not int
                or receipt.get("provenance_sha256") != member["SHA256"]
                or receipt.get("provenance_bytes") != member["Bytes"]
                or not isinstance(member.get("LogSnapshotSHA256"), str)
                or len(member["LogSnapshotSHA256"]) != 64
                or any(c not in "0123456789abcdef" for c in member["LogSnapshotSHA256"])):
            raise Refusal("original native capture receipt missing or conflicting")
        capture_path = Path(member["Path"])
        expected_capture = Path(original_role["OriginalDatabasePath"]) / "DRWA_NETWORK_IDENTITY_V1" / \
            "DRWA_ORIGINAL_GENERATION_PROVENANCE_V1"
        if capture_path != expected_capture:
            raise Refusal("retained capture differs from selected original role")
        try:
            relative = capture_path.relative_to(package / "node_working_dirs")
        except ValueError as exc:
            raise Refusal("retained capture is outside selected role state") from exc
        capture = state_root / relative
        capture_raw = exact(capture, member["SHA256"])
        if len(capture_raw) != member["Bytes"]:
            raise Refusal("retained capture length differs from original receipt")
        if receipt["original_role"] != capture_original_role(capture_raw, original_record["Identity"]["SHA256"]):
            raise Refusal("original native capture receipt missing or conflicting")
        main = role["MainConfig"]
        original_main = original_role["MainConfig"]
        expected_original_main = package / "node/config" / (
            "config_validator.toml" if Path(wd).name.startswith("validator")
            else "config_observer.toml")
        if original_main["Path"] != str(expected_original_main):
            raise Refusal("original role config differs from selected source")
        original_config = exact(expected_original_main, original_main["SHA256"])
        if len(original_config) != original_main["Bytes"]:
            raise Refusal("original role config length changed")
        try:
            projected_config = _capture.persisted_config_projection(original_config)
        except _capture.CaptureRefusal as exc:
            raise Refusal(str(exc)) from exc
        expected_main = package / "node/config" / (
            "config_validator_persisted.toml" if Path(wd).name.startswith("validator")
            else "config_observer_persisted.toml")
        if (main["Path"] != str(expected_main)
                or exact(expected_main, main["SHA256"]) != projected_config
                or len(projected_config) != main["Bytes"]):
            raise Refusal("persisted role config differs from selected projection")
    return role_by_wd


def plan(manifest_path, manifest_pin, prior_work, inventory_path, inventory_pin, anchor, work):
    manifest = json.loads(exact(manifest_path, manifest_pin))
    package = Path(manifest["package_root"])
    if package.resolve(strict=True) != package or not package.is_dir():
        raise Refusal("package root is not canonical")
    clean_result(prior_work, manifest_pin, manifest)
    selected_original(manifest, manifest_pin, package)
    inventory = json.loads(exact(inventory_path, inventory_pin))
    selected_role_bindings(manifest, package, inventory, anchor, prior_work / "view-node_working_dirs")
    if (not work.is_absolute() or not prior_work.is_absolute() or work.exists()
            or package == work or package in work.parents
            or prior_work.resolve(strict=True) != prior_work):
        raise Refusal("cold work directory must be fresh")
    prior_state = prior_work / "view-node_working_dirs"
    files(prior_state)
    work.mkdir(mode=0o700)
    view = work / "view-node_working_dirs"
    shutil.copytree(prior_state, view, symlinks=False)
    identity = package_identity(package, view)
    selected = {"schema": "drwa-cold-localnet-plan-v1", "manifest": str(manifest_path),
                "manifest_sha256": manifest_pin, "prior_work": str(prior_work),
                "inventory": str(inventory_path), "inventory_sha256": inventory_pin,
                "persisted_anchor": anchor, "package_root": str(package),
                "package_sha256": identity, "work": str(work)}
    raw = (json.dumps(selected, sort_keys=True, separators=(",", ":")) + "\n").encode()
    (work / "COLD_PLAN.json").write_bytes(raw)
    print(json.dumps({"plan_sha256": sha(raw), "package_sha256": identity}, sort_keys=True))


def run(plan_path, plan_pin, owner_sealed, target_epoch):
    selected = json.loads(exact(plan_path, plan_pin))
    if (selected.get("schema") != "drwa-cold-localnet-plan-v1" or owner_sealed != selected["package_sha256"]
            or target_epoch < 1 or target_epoch > 100):
        raise Refusal("cold plan or owner package seal mismatch")
    work = Path(selected["work"])
    if plan_path != work / "COLD_PLAN.json" or (work / "out").exists():
        raise Refusal("cold plan already used")
    manifest = json.loads(exact(selected["manifest"], selected["manifest_sha256"]))
    package = Path(selected["package_root"])
    selected_original(manifest, selected["manifest_sha256"], package)
    clean_result(Path(selected["prior_work"]), selected["manifest_sha256"], manifest)
    inventory = json.loads(exact(selected["inventory"], selected["inventory_sha256"]))
    if package_identity(package, work / "view-node_working_dirs") != owner_sealed:
        raise Refusal("cold package or state changed after seal")
    role_by_wd = selected_role_bindings(manifest, package, inventory, selected["persisted_anchor"],
                                        work / "view-node_working_dirs")
    script = Path(__file__).parent.parent / "drwa_run.sh"
    expected_script = Path(selected["manifest"]).parent / "pinned/node-source/scripts/testnet/drwa_run.sh"
    try:
        selected_script = expected_script.resolve(strict=True)
    except OSError as exc:
        raise Refusal("manifest-selected cold launcher unavailable") from exc
    if script.resolve(strict=True) != selected_script:
        raise Refusal("cold launcher is not the manifest-selected node source")
    record_path = selected["persisted_anchor"].split(":", 2)[2]
    exact(record_path, selected["persisted_anchor"].split(":", 2)[0])
    admission = work / "admission"
    admission.mkdir()
    bindir = work / "bin"
    bindir.mkdir()
    wrapper = bindir / "tmux"
    wrapper.write_text(selected_tmux_wrapper(manifest, package))
    wrapper.chmod(0o700)
    (admission / "operator.json").write_text(json.dumps({"mode": "original",
        "startup_anchor": selected["persisted_anchor"],
        "overlay": manifest["operator_env"]["NATIVE_DRWA_OVERLAY"]}) + "\n")
    out = work / "out"
    out.mkdir()
    (work / "COMMAND.json").write_text(json.dumps({"manifest": {"path": selected["manifest"],
        "sha256": selected["manifest_sha256"]}, "mode": "cold", "package_sha256": owner_sealed}) + "\n")
    role_mounts = ["--ro-bind", str(work / "view-node_working_dirs"),
                   str(package / "node_working_dirs")]
    for role in manifest["roles"]:
        wd = role["argv"][role["argv"].index("-working-directory") + 1]
        db = role_by_wd[wd]["OriginalDatabasePath"]
        for target in (db, *(str(Path(wd) / leaf) for leaf in role["writer_leaves"])):
            source = work / "view-node_working_dirs" / Path(target).relative_to(package / "node_working_dirs")
            if not source.is_dir():
                raise Refusal("retained role state is incomplete")
            role_mounts += ["--bind", str(source), target]
    role_status = role_status_urls(manifest["roles"])
    env = {"PATH": str(bindir) + ":/usr/bin:/bin:/usr/sbin", "LC_ALL": "C", "HOME": str(work), "TERM": "xterm",
           "DRWA_TMUX_PANE_STATE": str(work / "pane-state"),
           **manifest["operator_env"], "NATIVE_DRWA_STARTUP_RECORD": selected["persisted_anchor"],
           "NATIVE_DRWA_CONFIG_VARIANT": "persisted"}
    inner = ("import json,subprocess,sys,time,urllib.request\n"
             "script,seal,target,out,urls=sys.argv[1:]\n"
             "urls=json.loads(urls)\n"
             "rows=[]; started=False\n"
             "def step(name,args,timeout):\n"
             " with open(out+'/'+name+'.stdout','wb') as stdout,open(out+'/'+name+'.stderr','wb') as stderr:\n"
             "  p=subprocess.run(args,timeout=timeout,stdout=stdout,stderr=stderr)\n"
             " rows.append({'name':name,'exit':p.returncode}); return p.returncode\n"
             "try:\n"
             " started=True\n"
             " if step('start',['/bin/bash',script,'start-persisted',seal],150): raise RuntimeError('start refused')\n"
             " until=time.monotonic()+540\n"
             " while time.monotonic()<until:\n"
             "  try:\n"
             "   status={role:json.load(urllib.request.urlopen(url,timeout=2)) for role,url in urls.items()}\n"
             "   if all(x['code']=='successful' and x['data']['metrics']['erd_epoch_number']>=int(target) and x['data']['metrics']['erd_is_syncing']==0 for x in status.values()): break\n"
             "  except (OSError,KeyError,ValueError,TypeError): pass\n"
             "  time.sleep(3)\n"
             " else: raise RuntimeError('target epoch not observed')\n"
             " json.dump({role:{'epoch':x['data']['metrics']['erd_epoch_number'],'shard':x['data']['metrics']['erd_shard_id'],'nonce':x['data']['metrics']['erd_nonce']} for role,x in status.items()},open(out+'/role-status.json','w'))\n"
             " if step('health',['/bin/bash',script,'health'],120): raise RuntimeError('role health refused')\n"
             "except Exception as e: rows.append({'name':'refusal','error':str(e)})\n"
             "finally:\n"
             " if started: step('shutdown',['/bin/bash',script,'stop'],60)\n"
             " json.dump({'results':rows},open(out+'/RESULT.json','w'))\n"
             "sys.exit(0 if rows and all(r.get('exit',1)==0 for r in rows) else 1)\n")
    argv = ["/usr/bin/bwrap", "--die-with-parent", "--new-session", "--unshare-all", "--cap-drop", "ALL", "--clearenv"]
    for key, value in env.items():
        argv += ["--setenv", key, value]
    argv += ["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
             "--bind", str(package), str(package), "--bind", str(work), str(work), *role_mounts]
    for relative in ("node/config/drwa-startup-record.json", "node/config/drwa-startup-record-persisted.json",
                     "node/config/config_validator.toml", "node/config/config_observer.toml",
                     "node/config/config_validator_persisted.toml", "node/config/config_observer_persisted.toml",
                     "node/config/nodesSetup.json", "node/config/drwa.toml"):
        path = str(package / relative)
        argv += ["--ro-bind", path, path]
    argv += ["--tmpfs", "/opt", "--ro-bind", str(admission), "/opt/original-generation-release",
             "--remount-ro", "/opt", "--chdir", str(package), "--", "/usr/bin/python3", "-I", "-B", "-c",
             inner, str(script), owner_sealed, str(target_epoch), str(out), json.dumps(role_status)]
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, timeout=900)
    (out / "COLD_RESULT.json").write_text(json.dumps({"bwrap_exit": result.returncode}) + "\n")
    return result.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("plan")
    for name in ("manifest", "manifest-sha256", "prior-work", "inventory", "inventory-sha256", "anchor", "work"):
        p.add_argument("--" + name, required=True)
    p = commands.add_parser("run")
    for name in ("plan", "plan-sha256", "owner-sealed", "target-epoch"):
        p.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        if args.command == "plan":
            plan(Path(args.manifest), args.manifest_sha256, Path(args.prior_work),
                 Path(args.inventory), args.inventory_sha256, args.anchor, Path(args.work))
            return 0
        return run(Path(args.plan), args.plan_sha256, args.owner_sealed, int(args.target_epoch))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f"DRWA cold view refused: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
