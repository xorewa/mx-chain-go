"""Offline selected-source and retained-state checks; no node is launched."""

import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import ModuleType, SimpleNamespace
from unittest import mock


SCRIPT = Path(__file__).parent / "include" / "drwa_cold_view.py"
SPEC = importlib.util.spec_from_file_location("drwa_cold_view", SCRIPT)
cold = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cold)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def synthetic_v1_capture(role=0, shards=3):
    fields = [b"DRWA_ORIGINAL_GENERATION_PROVENANCE_V1", b"synthetic original identity",
              b"c" * 32, shards.to_bytes(4, "big"), role.to_bytes(4, "big"),
              b"r" * 32, (123).to_bytes(8, "big")]
    fields.extend(f"synthetic header {shard}".encode() for shard in range(shards + 1))
    return b"".join(b"\x0a" + bytes([len(field)]) + field for field in fields)


class ColdViewPlanTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        bytecode = mock.patch.object(sys, "dont_write_bytecode", True)
        bytecode.start()
        self.addCleanup(bytecode.stop)
        root = Path(self.temp.name)
        self.package = root / "package"
        cfg = self.package / "node/config"
        cfg.mkdir(parents=True)
        wd = self.package / "node_working_dirs/validator0"
        wd.mkdir(parents=True)
        original = cfg / "drwa-startup-record.json"
        original_config_bytes = (b"[GeneralSettings]\nChainID = 'test'\n"
                                 b"[[GeneralSettings.DRWAInitialProgrammeInputs]]\n"
                                 b"Path = '/programme'\nSHA256 = 'pinned'\n"
                                 b"[GeneralSettings.DRWADeploymentIdentity]\nPath = '/identity'\n")
        persisted_config_bytes = (b"[GeneralSettings]\nChainID = 'test'\n"
                                  b"[GeneralSettings.DRWADeploymentIdentity]\nPath = '/identity'\n")
        original.write_text('Mode = "original"\n[Identity]\n'
                            + f'SHA256 = "{sha(b"synthetic original identity")}"\n'
                            + '[[Programmes]]\nPath="/p"\n'
                            + f'[[Roles]]\nWorkingDirectory = {json.dumps(str(wd))}\n'
                            + f'OriginalDatabasePath = {json.dumps(str(wd / "db/test"))}\n'
                            + '[Roles.NativeHistory]\nBytes = 8388608\nEntries = 32768\n'
                            + '[Roles.MainConfig]\n'
                            + f'Path = {json.dumps(str(cfg / "config_validator.toml"))}\n'
                            + f'SHA256 = "{sha(original_config_bytes)}"\n'
                            + f'Bytes = {len(original_config_bytes)}\n')
        self.original_anchor = f"{sha(original.read_bytes())}:{original.stat().st_size}:{original}"
        old = {"Path": str(original), "SHA256": sha(original.read_bytes()), "Bytes": original.stat().st_size}
        self.capture_bytes = synthetic_v1_capture()
        provenance = {"Path": str(wd / "db/test/DRWA_NETWORK_IDENTITY_V1/DRWA_ORIGINAL_GENERATION_PROVENANCE_V1"),
                      "SHA256": sha(self.capture_bytes), "Bytes": len(self.capture_bytes)}
        current_main = cfg / "config_validator_persisted.toml"
        current_main.write_bytes(persisted_config_bytes)
        persisted = cfg / "drwa-startup-record-persisted.json"
        persisted.write_text('Mode = "persisted"\n[Predecessor]\n'
                             + "\n".join(f'{k} = {json.dumps(v)}' if isinstance(v, str) else f'{k} = {v}'
                                         for k, v in old.items()) + "\n"
                             + f'[[Roles]]\nWorkingDirectory = {json.dumps(str(wd))}\n'
                             + f'OriginalDatabasePath = {json.dumps(str(wd / "db/test"))}\n'
                             + '[Roles.NativeHistory]\nBytes = 8388608\nEntries = 32768\n'
                             + '[Roles.MainConfig]\n'
                             + f'Path = {json.dumps(str(current_main))}\n'
                             + f'SHA256 = "{sha(current_main.read_bytes())}"\nBytes = {current_main.stat().st_size}\n'
                             + '[Roles.Provenance]\n'
                             + "\n".join(f'{k} = {json.dumps(v)}' if isinstance(v, str) else f'{k} = {v}'
                                         for k, v in provenance.items()) + "\n")
        self.anchor = f"{sha(persisted.read_bytes())}:{persisted.stat().st_size}:{persisted}"
        for name in ("config_validator.toml", "config_observer.toml"):
            (cfg / name).write_bytes(original_config_bytes)
        (cfg / "drwa.toml").write_text("original static member\n")
        for name in ("config_validator_persisted.toml", "config_observer_persisted.toml"):
            (cfg / name).write_bytes(persisted_config_bytes)
        allowed = {"node/config/config_validator_persisted.toml",
                   "node/config/config_observer_persisted.toml",
                   "node/config/drwa-startup-record-persisted.json"}
        members = {relative: {"sha256": sha(path.read_bytes()), "bytes": path.stat().st_size}
                   for relative, path in cold.files(self.package).items() if relative not in allowed}
        selected_dir = root / "pinned/node-source/scripts/testnet"
        (selected_dir / "include").mkdir(parents=True)
        shutil.copy2(Path(__file__).parent / "drwa_run.sh", selected_dir / "drwa_run.sh")
        shutil.copy2(SCRIPT, selected_dir / "include/drwa_cold_view.py")
        shutil.copy2(SCRIPT.with_name("drwa_capture.py"), selected_dir / "include/drwa_capture.py")
        selected_tree = cold.selected_source_tree(root / "pinned/node-source").hex()
        operator = root / "operator/launch_startup_view.py"
        operator.parent.mkdir()
        operator.write_text('STABLE_PANE_TMUX = "#!/bin/bash\\n# DRWA_TMUX_PANE_STATE\\nexec /usr/bin/tmux \\\"$@\\\"\\n"\n')
        manifest = {"package_root": str(self.package), "members": members,
                    "node": {"tree": selected_tree},
                    "frozen_operator": {"members": {"launch_startup_view.py": {
                        "sha256": sha(operator.read_bytes()), "bytes": operator.stat().st_size}}},
                    "operator_env": {"NATIVE_DRWA_STARTUP_RECORD": self.original_anchor,
                                     "NATIVE_DRWA_OVERLAY": str(cfg / "drwa.toml")},
                    "roles": [{"id": "validator0", "argv": ["node", "-working-directory", str(wd),
                              "-rest-api-interface", "127.0.0.1:9500"],
                               "writer_leaves": ["logs"]}]}
        self.manifest = root / "manifest.json"
        self.manifest.write_text(json.dumps(manifest))
        self.manifest_pin = sha(self.manifest.read_bytes())
        self.inventory = root / "capture-pins.json"
        receipt = {"schema": "drwa-original-capture-receipt-v1",
                   "startup_record_sha256": self.original_anchor.split(":", 1)[0],
                   "original_identity_sha256": sha(b"synthetic original identity"), "original_role": 0,
                   "provenance_sha256": provenance["SHA256"], "provenance_bytes": provenance["Bytes"]}
        self.inventory.write_text(json.dumps({"schema": "drwa-original-capture-pins-v1",
                                              "original_anchor": self.original_anchor,
                                              "roles": {str(wd): provenance | {"Receipt": receipt,
                                                                                "LogSnapshotSHA256": sha(b"original log")}}}))
        self.inventory_pin = sha(self.inventory.read_bytes())
        self.prior = root / "prior"
        (self.prior / "out").mkdir(parents=True)
        (self.prior / "COMMAND.json").write_text(json.dumps({"manifest": {"sha256": self.manifest_pin},
                                                              "mode": "session"}))
        (self.prior / "out/RESULT.json").write_text(json.dumps({"results": [
            {"name": "start", "exit": 0}, {"name": "shutdown", "exit": 0}],
            "start_inside_window": True}))
        (self.prior / "out/PUBLISHER.json").write_text(json.dumps({"issued": {"validator0": {}}}))
        self.view = self.prior / "view-node_working_dirs"
        (self.view / "validator0/db/test").mkdir(parents=True)
        (self.view / "validator0/logs").mkdir()
        (self.view / "validator0/db/test/native-state").write_bytes(b"retained selected state")
        captured = self.view / "validator0/db/test/DRWA_NETWORK_IDENTITY_V1/DRWA_ORIGINAL_GENERATION_PROVENANCE_V1"
        captured.parent.mkdir()
        captured.write_bytes(self.capture_bytes)
        self.work = root / "cold"

    def args(self):
        return ["bash", str(self.manifest.parent / "pinned/node-source/scripts/testnet/drwa_run.sh"), "cold-plan",
                "--manifest", str(self.manifest), "--manifest-sha256", self.manifest_pin,
                "--prior-work", str(self.prior), "--inventory", str(self.inventory),
                "--inventory-sha256", self.inventory_pin, "--anchor", self.anchor,
                "--work", str(self.work)]

    def test_seals_copied_state_and_refuses_mutation_before_cold_launch(self):
        result = subprocess.run(self.args(), capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)
        selected = json.loads(result.stdout)
        self.assertEqual(selected["package_sha256"], cold.package_identity(
            self.package, self.work / "view-node_working_dirs"))
        merged = self.work.parent / "merged"
        shutil.copytree(self.package, merged)
        shutil.copytree(self.work / "view-node_working_dirs", merged / "node_working_dirs", dirs_exist_ok=True)
        native = subprocess.run(["bash", "-c", "find . -type f -print0 | sort -z | xargs -0 sha256sum --zero | sha256sum"],
                                cwd=merged, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, capture_output=True, text=True)
        self.assertEqual(0, native.returncode, native.stderr)
        self.assertEqual(selected["package_sha256"], native.stdout.split()[0])
        plan_path = self.work / "COLD_PLAN.json"
        self.assertEqual(selected["plan_sha256"], sha(plan_path.read_bytes()))
        retained = self.work / "view-node_working_dirs/validator0/db/test/native-state"
        self.assertEqual(b"retained selected state", retained.read_bytes())
        with self.assertRaisesRegex(cold.Refusal, "not the manifest-selected node source"):
            cold.run(plan_path, selected["plan_sha256"], selected["package_sha256"], 4)
        self.assertFalse((self.work / "out").exists())
        retained.write_bytes(b"changed after seal")
        with self.assertRaisesRegex(cold.Refusal, "changed after seal"):
            cold.run(plan_path, selected["plan_sha256"], selected["package_sha256"], 4)
        self.assertFalse((self.work / "out").exists())

    def test_requires_clean_prior_shutdown_and_unchanged_original_members(self):
        (self.prior / "out/RESULT.json").write_text(json.dumps({"results": [
            {"name": "start", "exit": 0}, {"name": "shutdown", "exit": 1}]}))
        refused = subprocess.run(self.args(), capture_output=True, text=True)
        self.assertNotEqual(0, refused.returncode)
        self.assertIn("clean start and shutdown", refused.stderr)
        self.assertFalse(self.work.exists())
        (self.prior / "out/RESULT.json").write_text(json.dumps({"results": [
            {"name": "start", "exit": 0}, {"name": "shutdown", "exit": 0}],
            "start_inside_window": True}))
        (self.package / "node/config/config_validator.toml").write_text("changed original member\n")
        refused = subprocess.run(self.args(), capture_output=True, text=True)
        self.assertNotEqual(0, refused.returncode)
        self.assertIn("original static package member changed", refused.stderr)
        self.assertFalse(self.work.exists())

    def test_refuses_changed_selected_node_source(self):
        source = self.manifest.parent / "pinned/node-source/scripts/testnet/drwa_run.sh"
        source.write_bytes(source.read_bytes() + b"\n# changed after pin\n")
        refused = subprocess.run(self.args(), capture_output=True, text=True)
        self.assertNotEqual(0, refused.returncode)
        self.assertIn("selected node source differs", refused.stderr)
        self.assertFalse(self.work.exists())

    def test_refuses_changed_pane_operator(self):
        operator = self.manifest.parent / "operator/launch_startup_view.py"
        operator.write_bytes(operator.read_bytes() + b"# changed\n")
        refused = subprocess.run(self.args(), capture_output=True, text=True)
        self.assertNotEqual(0, refused.returncode)
        self.assertIn("selected file digest mismatch", refused.stderr)
        self.assertFalse(self.work.exists())

    def test_resealed_inventory_without_native_receipt_is_refused(self):
        inventory = json.loads(self.inventory.read_text())
        member = next(iter(inventory["roles"].values()))
        del member["Receipt"]
        self.inventory.write_text(json.dumps(inventory))
        self.inventory_pin = sha(self.inventory.read_bytes())
        refused = subprocess.run(self.args(), capture_output=True, text=True)
        self.assertNotEqual(0, refused.returncode)
        self.assertIn("native capture receipt missing", refused.stderr)
        self.assertFalse(self.work.exists())

    def test_resealed_receipt_with_absolute_path_is_refused(self):
        inventory = json.loads(self.inventory.read_text())
        member = next(iter(inventory["roles"].values()))
        member["Receipt"]["original_database_path"] = str(self.package / "node_working_dirs/validator0/db/test")
        self.inventory.write_text(json.dumps(inventory))
        self.inventory_pin = sha(self.inventory.read_bytes())
        refused = subprocess.run(self.args(), capture_output=True, text=True)
        self.assertNotEqual(0, refused.returncode)
        self.assertIn("native capture receipt missing or conflicting", refused.stderr)
        self.assertFalse(self.work.exists())

    def test_resealed_receipt_with_wrong_native_role_is_refused(self):
        inventory = json.loads(self.inventory.read_text())
        member = next(iter(inventory["roles"].values()))
        member["Receipt"]["original_role"] = 1
        self.inventory.write_text(json.dumps(inventory))
        self.inventory_pin = sha(self.inventory.read_bytes())
        refused = subprocess.run(self.args(), capture_output=True, text=True)
        self.assertNotEqual(0, refused.returncode)
        self.assertIn("native capture receipt missing or conflicting", refused.stderr)
        self.assertFalse(self.work.exists())

    def test_cold_run_rechecks_original_role_after_plan(self):
        planned = subprocess.run(self.args(), capture_output=True, text=True)
        self.assertEqual(0, planned.returncode, planned.stderr)
        selected = json.loads(planned.stdout)
        inventory = json.loads(self.inventory.read_text())
        next(iter(inventory["roles"].values()))["Receipt"]["original_role"] = 1
        self.inventory.write_text(json.dumps(inventory))
        plan_path = self.work / "COLD_PLAN.json"
        plan = json.loads(plan_path.read_text())
        plan["inventory_sha256"] = sha(self.inventory.read_bytes())
        plan_path.write_text(json.dumps(plan))
        selected_helper = self.manifest.parent / "pinned/node-source/scripts/testnet/include/drwa_cold_view.py"
        source = ModuleType("selected_cold_role_refusal")
        source.__file__ = str(selected_helper)
        with mock.patch.object(sys, "dont_write_bytecode", True):
            exec(compile(selected_helper.read_bytes(), str(selected_helper), "exec"), source.__dict__)
        with mock.patch.object(source.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as launch:
            with self.assertRaisesRegex(source.Refusal, "original native capture receipt missing or conflicting"):
                source.run(plan_path, sha(plan_path.read_bytes()), selected["package_sha256"], 4)
        launch.assert_not_called()
        self.assertFalse((self.work / "out").exists())

    def test_persisted_config_must_be_projection_of_original(self):
        path = self.package / "node/config/config_validator_persisted.toml"
        before = path.read_bytes()
        after = b"[GeneralSettings]\nChainID = 'different'\n"
        path.write_bytes(after)
        record_path = self.package / "node/config/drwa-startup-record-persisted.json"
        record = record_path.read_text()
        old_member = f'SHA256 = "{sha(before)}"\nBytes = {len(before)}'
        new_member = f'SHA256 = "{sha(after)}"\nBytes = {len(after)}'
        self.assertEqual(1, record.count(old_member))
        record_path.write_text(record.replace(old_member, new_member))
        self.anchor = f"{sha(record_path.read_bytes())}:{record_path.stat().st_size}:{record_path}"
        refused = subprocess.run(self.args(), capture_output=True, text=True)
        self.assertNotEqual(0, refused.returncode)
        self.assertIn("persisted role config differs from selected projection", refused.stderr)
        self.assertFalse(self.work.exists())

    def test_only_selected_loopback_role_status_can_be_polled(self):
        role = {"id": "validator0", "argv": ["node", "-rest-api-interface", "127.0.0.1:9500"]}
        self.assertEqual({"validator0": "http://127.0.0.1:9500/node/status"},
                         cold.role_status_urls([role]))
        role["argv"][-1] = "0.0.0.0:9500"
        with self.assertRaisesRegex(cold.Refusal, "not loopback"):
            cold.role_status_urls([role])
        role["argv"][-1] = "127.0.0.1:9500"
        with self.assertRaisesRegex(cold.Refusal, "duplicated"):
            cold.role_status_urls([role, {"id": "observer0", "argv": role["argv"]}])

    def test_cold_launch_argv_uses_selected_source_and_loopback_view_without_execution(self):
        planned = subprocess.run(self.args(), capture_output=True, text=True)
        self.assertEqual(0, planned.returncode, planned.stderr)
        selected = json.loads(planned.stdout)
        selected_dir = self.manifest.parent / "pinned/node-source/scripts/testnet"
        selected_helper = selected_dir / "include/drwa_cold_view.py"
        selected_tree = json.loads(self.manifest.read_text())["node"]["tree"]
        self.assertEqual(selected_tree, cold.selected_source_tree(selected_dir.parent.parent).hex())
        source = ModuleType("selected_cold")
        source.__file__ = str(selected_helper)
        with mock.patch.object(sys, "dont_write_bytecode", True):
            exec(compile(selected_helper.read_bytes(), str(selected_helper), "exec"), source.__dict__)
        self.assertEqual(selected_tree, cold.selected_source_tree(selected_dir.parent.parent).hex())
        with mock.patch.object(source.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as launch:
            self.assertEqual(0, source.run(self.work / "COLD_PLAN.json", selected["plan_sha256"],
                                           selected["package_sha256"], 4))
        argv = launch.call_args.args[0]
        self.assertEqual("/usr/bin/bwrap", argv[0])
        self.assertIn("--unshare-all", argv)
        self.assertIn("NATIVE_DRWA_CONFIG_VARIANT", argv)
        self.assertIn("persisted", argv)
        self.assertIn(str(self.work / "admission"), argv)
        self.assertIn(str(self.work / "bin") + ":/usr/bin:/bin:/usr/sbin", argv)
        self.assertEqual(source.selected_tmux_wrapper(json.loads(self.manifest.read_text()), self.package),
                         (self.work / "bin/tmux").read_text())
        self.assertIn(str(self.work / "view-node_working_dirs/validator0/db/test"), argv)
        self.assertIn("http://127.0.0.1:9500/node/status", argv[-1])
        compile(argv[argv.index("-c") + 1], "<selected cold view>", "exec")


if __name__ == "__main__":
    unittest.main()
