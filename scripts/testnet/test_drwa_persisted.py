"""Offline refusal and exact projection tests for cold DRWA startup."""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import unittest


SCRIPT = Path(__file__).parent / "include" / "drwa_persisted.py"
SPEC = importlib.util.spec_from_file_location("drwa_persisted", SCRIPT)
drwa = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(drwa)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def synthetic_v1_capture(role=0, shards=3):
    fields = [b"DRWA_ORIGINAL_GENERATION_PROVENANCE_V1", b"synthetic original identity",
              b"c" * 32, shards.to_bytes(4, "big"), role.to_bytes(4, "big"),
              b"r" * 32, (123).to_bytes(8, "big")]
    fields.extend(f"synthetic header {shard}".encode() for shard in range(shards + 1))
    return b"".join(b"\x0a" + bytes([len(field)]) + field for field in fields)


class PersistedLauncherSourceTest(unittest.TestCase):
    def test_selected_helper_does_not_write_python_bytecode(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "scripts/testnet"
            include = root / "include"
            include.mkdir(parents=True)
            shutil.copy2(Path(__file__).parent / "drwa_run.sh", root / "drwa_run.sh")
            for name in ("drwa_persisted.py", "drwa_capture.py"):
                shutil.copy2(Path(__file__).parent / "include" / name, include / name)
            env = os.environ.copy()
            env.pop("PYTHONDONTWRITEBYTECODE", None)
            result = subprocess.run(["bash", str(root / "drwa_run.sh"), "seal-captures"],
                                    cwd=directory, env=env, capture_output=True, text=True)
            self.assertNotEqual(0, result.returncode)
            self.assertFalse((include / "__pycache__").exists(),
                             "selected helper wrote bytecode into the pinned source")


class PersistedPreparationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.config = root / "config_validator.toml"
        original_config = ("[GeneralSettings]\nChainID = 'test'\n"
                           "[[GeneralSettings.DRWAInitialProgrammeInputs]]\n"
                           "Path = '/programme'\nSHA256 = 'pinned'\n"
                           "[GeneralSettings.DRWADeploymentIdentity]\nPath = '/identity'\n")
        self.config.write_text(original_config)
        self.role = root / "validator0"
        self.database = self.role / "db" / "test"
        capture = self.database / "DRWA_NETWORK_IDENTITY_V1" / "DRWA_ORIGINAL_GENERATION_PROVENANCE_V1"
        capture.parent.mkdir(parents=True)
        capture.write_bytes(synthetic_v1_capture())
        self.capture = capture
        self.node_binary = root / "node.bin"
        self.node_binary.write_bytes(b"selected native executable")
        release = root / "release.json"
        release.write_text(json.dumps({"binary_members": {"node": {
            "binary_sha256": sha(self.node_binary.read_bytes()), "bytes": self.node_binary.stat().st_size}}}))
        self.original = root / "drwa-startup-record.json"
        original = (f'Mode = "original"\nChainID = "test"\n'
                    'OriginalReleaseWaitMilliseconds = 1000\nOriginalReleaseMaxBytes = 4096\n'
                    f'[Release]\nPath = {json.dumps(str(release))}\n'
                    f'SHA256 = "{sha(release.read_bytes())}"\nBytes = {release.stat().st_size}\n'
                    f'[Identity]\nSHA256 = "{sha(b"synthetic original identity")}"\n'
                    '[[Programmes]]\nPath = "/programme"\nSHA256 = "pinned"\n'
                    f'[[Roles]]\nWorkingDirectory = {json.dumps(str(self.role))}\n'
                    f'OriginalDatabasePath = {json.dumps(str(self.database))}\n'
                    f'[Roles.MainConfig]\nPath = {json.dumps(str(self.config))}\n'
                    f'SHA256 = "{sha(self.config.read_bytes())}"\nBytes = {self.config.stat().st_size}\n'
                    '[Roles.NativeHistory]\nBytes = 8388608\nEntries = 32768\n')
        self.original.write_text(original)
        self.anchor = f"{sha(self.original.read_bytes())}:{self.original.stat().st_size}:{self.original}"
        self.inventory = root / "capture-pins.json"
        receipt = {"schema": "drwa-original-capture-receipt-v1",
                   "startup_record_sha256": self.anchor.split(":", 1)[0],
                   "original_identity_sha256": sha(b"synthetic original identity"), "original_role": 0,
                   "provenance_sha256": sha(capture.read_bytes()),
                   "provenance_bytes": capture.stat().st_size}
        self.inventory.write_text(json.dumps({
            "schema": "drwa-original-capture-pins-v1", "original_anchor": self.anchor,
            "roles": {str(self.role): {"Path": str(capture), "SHA256": sha(capture.read_bytes()),
                                      "Bytes": capture.stat().st_size, "Receipt": receipt,
                                      "LogSnapshotSHA256": sha(b"pinned native log")}}}, sort_keys=True))
        self.inventory_pin = sha(self.inventory.read_bytes())
        self.output = root / "drwa-startup-record-persisted.json"
        self.proc_root = root / "proc"

    def role_log_selection(self, log_file):
        proc = self.proc_root / "123"
        (proc / "fd").mkdir(parents=True)
        (proc / "fdinfo").mkdir()
        (proc / "exe").symlink_to(self.node_binary)
        (proc / "fd/3").symlink_to(log_file)
        (proc / "fdinfo/3").write_text("flags: 0100001\n")
        (proc / "cmdline").write_bytes(b"node\0-working-directory\0" + os.fsencode(self.role)
                                       + b"\0--drwa-startup-record\0" + self.anchor.encode() + b"\0")
        role_logs = self.config.parent / "role-logs.json"
        role_logs.write_text(json.dumps({"node_binary": str(self.node_binary),
                                         "roles": {str(self.role): {"path": str(log_file), "pid": 123}}}))
        return role_logs

    def prepare(self):
        with contextlib.redirect_stdout(io.StringIO()) as stream:
            drwa.prepare(self.anchor, self.inventory, self.inventory_pin, self.output)
        return stream.getvalue().strip()

    def test_projects_pinned_original_and_role_capture(self):
        anchor = self.prepare()
        record = tomllib.loads(self.output.read_text())
        self.assertEqual("persisted", record["Mode"])
        self.assertNotIn("Programmes", record)
        self.assertEqual(self.anchor.split(":", 1)[0], record["Predecessor"]["SHA256"])
        self.assertEqual(sha(self.capture.read_bytes()), record["Roles"][0]["Provenance"]["SHA256"])
        self.assertEqual({"Bytes": 8388608, "Entries": 32768}, record["Roles"][0]["NativeHistory"])
        main = record["Roles"][0]["MainConfig"]
        self.assertEqual(sha(Path(main["Path"]).read_bytes()), main["SHA256"])
        self.assertNotIn("DRWAInitialProgrammeInputs", tomllib.loads(Path(main["Path"]).read_text())["GeneralSettings"])
        self.assertEqual(sha(self.output.read_bytes()), anchor.split(":", 1)[0])
        with self.assertRaisesRegex(drwa.Refusal, "already exists"):
            self.prepare()

    def test_missing_or_partial_history_refuses_before_persisted_projection(self):
        for history in (None, {}, {"Bytes": 8388608}, {"Bytes": 8388608, "Entries": 0}):
            role = {"WorkingDirectory": str(self.role)}
            if history is not None:
                role["NativeHistory"] = history
            with self.assertRaisesRegex(drwa.Refusal, "every role needs admitted NativeHistory"):
                drwa.require_native_history([role])
        self.assertFalse(self.output.exists())

    def test_refuses_changed_capture_instead_of_self_pinning(self):
        self.capture.write_bytes(b"different retained disk bytes")
        with self.assertRaisesRegex(drwa.Refusal, "pinned member mismatch"):
            self.prepare()
        self.assertFalse(self.output.exists())
        self.assertFalse(self.config.with_name("config_validator_persisted.toml").exists())

    def test_refuses_unpinned_inventory_and_wrong_role_path(self):
        self.inventory.write_bytes(self.inventory.read_bytes() + b"\n")
        with self.assertRaisesRegex(drwa.Refusal, "pinned member mismatch"):
            self.prepare()
        self.inventory_pin = sha(self.inventory.read_bytes())
        content = json.loads(self.inventory.read_text())
        content["roles"][str(self.role)]["Path"] = str(self.config)
        self.inventory.write_text(json.dumps(content))
        self.inventory_pin = sha(self.inventory.read_bytes())
        with self.assertRaisesRegex(drwa.Refusal, "capture path"):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_seals_native_receipt_not_retained_file_hash(self):
        log_dir = self.role / "logs"
        log_dir.mkdir()
        log_file = log_dir / "node.log"
        receipt = {"schema": "drwa-original-capture-receipt-v1",
                   "startup_record_sha256": self.anchor.split(":", 1)[0],
                   "original_identity_sha256": sha(b"synthetic original identity"), "original_role": 0,
                   "provenance_sha256": sha(self.capture.read_bytes()),
                   "provenance_bytes": self.capture.stat().st_size}
        log_file.write_text("INFO DRWA_ORIGINAL_GENERATION_CAPTURE_V1 " + json.dumps(receipt) + "\n")
        role_logs = self.role_log_selection(log_file)
        self.inventory.unlink()
        with contextlib.redirect_stdout(io.StringIO()) as sealed:
            drwa.seal_live(self.anchor, str(self.node_binary), self.inventory, 1, self.proc_root)
        self.assertEqual(sha(self.inventory.read_bytes()), sealed.getvalue().strip())
        self.inventory_pin = sealed.getvalue().strip()
        emitted_receipt = json.loads(self.inventory.read_text())["roles"][str(self.role)]["Receipt"]
        self.assertNotIn("/", json.dumps(emitted_receipt))
        self.assertNotIn("original_database_path", emitted_receipt)
        self.assertEqual(sha(self.capture.read_bytes()),
                         json.loads(self.inventory.read_text())["roles"][str(self.role)]["SHA256"])
        wrapper = Path(__file__).parent / "drwa_run.sh"
        prepared = subprocess.run(["bash", str(wrapper), "prepare-persisted", "--original-anchor", self.anchor,
                                   "--capture-inventory", str(self.inventory),
                                   "--capture-inventory-sha256", self.inventory_pin,
                                   "--retained-state-root", str(self.role.parent),
                                   "--output", str(self.output)], capture_output=True, text=True)
        self.assertEqual(0, prepared.returncode, prepared.stderr)
        self.assertEqual(sha(self.output.read_bytes()), prepared.stdout.split(":", 1)[0])
        self.output.unlink()
        self.capture.write_bytes(b"tampered after original receipt")
        with self.assertRaisesRegex(drwa.Refusal, "pinned member mismatch"):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_no_native_receipt_means_no_persisted_record(self):
        log_dir = self.role / "logs"
        log_dir.mkdir()
        log_file = log_dir / "node.log"
        log_file.write_text("INFO original generation ended without a capture receipt\n")
        role_logs = self.role_log_selection(log_file)
        self.inventory.unlink()
        with self.assertRaisesRegex(drwa.Refusal, "exactly one native capture receipt"):
            drwa.seal_receipts(self.anchor, role_logs, self.inventory, self.proc_root)
        self.assertFalse(self.inventory.exists())
        self.assertFalse(self.output.exists())

    def test_receipt_from_wrong_process_or_log_writer_is_refused(self):
        log_dir = self.role / "logs"
        log_dir.mkdir()
        log_file = log_dir / "node.log"
        log_file.write_text("INFO DRWA_ORIGINAL_GENERATION_CAPTURE_V1 " + json.dumps({
            "schema": "drwa-original-capture-receipt-v1",
            "startup_record_sha256": self.anchor.split(":", 1)[0],
            "original_identity_sha256": sha(b"synthetic original identity"), "original_role": 0,
            "provenance_sha256": sha(self.capture.read_bytes()),
            "provenance_bytes": self.capture.stat().st_size}) + "\n")
        role_logs = self.role_log_selection(log_file)
        self.inventory.unlink()
        (self.proc_root / "123" / "fd/3").unlink()
        with self.assertRaisesRegex(drwa.Refusal, "does not own the selected role log"):
            drwa.seal_receipts(self.anchor, role_logs, self.inventory, self.proc_root)
        (self.proc_root / "123" / "fd/3").symlink_to(log_file)
        (self.proc_root / "123" / "cmdline").write_bytes(b"node\0-working-directory\0/other\0")
        with self.assertRaisesRegex(drwa.Refusal, "does not own the selected role log"):
            drwa.seal_receipts(self.anchor, role_logs, self.inventory, self.proc_root)
        self.assertFalse(self.inventory.exists())

    def test_wrong_native_role_is_refused_at_seal_and_preparation(self):
        log_dir = self.role / "logs"
        log_dir.mkdir()
        log_file = log_dir / "node.log"
        content = json.loads(self.inventory.read_text())
        content["roles"][str(self.role)]["Receipt"]["original_role"] = 1
        receipt = content["roles"][str(self.role)]["Receipt"]
        log_file.write_text("INFO DRWA_ORIGINAL_GENERATION_CAPTURE_V1 " + json.dumps(receipt) + "\n")
        role_logs = self.role_log_selection(log_file)
        self.inventory.unlink()
        with self.assertRaisesRegex(drwa.Refusal, "native capture receipt does not bind the original role"):
            drwa.seal_receipts(self.anchor, role_logs, self.inventory, self.proc_root)
        self.assertFalse(self.inventory.exists())
        self.inventory.write_text(json.dumps(content))
        self.inventory_pin = sha(self.inventory.read_bytes())
        with self.assertRaisesRegex(drwa.Refusal, "original native capture receipt missing or conflicting"):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_read_only_log_holder_is_not_a_writer(self):
        log_dir = self.role / "logs"
        log_dir.mkdir()
        log_file = log_dir / "node.log"
        receipt = json.loads(self.inventory.read_text())["roles"][str(self.role)]["Receipt"]
        log_file.write_text("INFO DRWA_ORIGINAL_GENERATION_CAPTURE_V1 " + json.dumps(receipt) + "\n")
        role_logs = self.role_log_selection(log_file)
        (self.proc_root / "123/fdinfo/3").write_text("flags: 0100000\n")
        self.inventory.unlink()
        with self.assertRaisesRegex(drwa.Refusal, "does not own the selected role log"):
            drwa.seal_receipts(self.anchor, role_logs, self.inventory, self.proc_root)
        with self.assertRaisesRegex(drwa.Refusal, "native original capture receipt missing"):
            drwa.seal_live(self.anchor, str(self.node_binary), self.inventory, 1, self.proc_root)
        self.assertFalse(self.inventory.exists())

    def test_deployed_view_maps_retained_bytes_to_original_record_path(self):
        session = self.config.parent / "session"
        state = session / "view-node_working_dirs"
        retained = state / self.role.name / self.capture.relative_to(self.role)
        retained.parent.mkdir(parents=True)
        shutil.copy2(self.capture, retained)
        self.capture.unlink()
        log_dir = state / self.role.name / "logs"
        log_dir.mkdir()
        log_file = log_dir / "node.log"
        receipt = json.loads(self.inventory.read_text())["roles"][str(self.role)]["Receipt"]
        log_file.write_text("INFO DRWA_ORIGINAL_GENERATION_CAPTURE_V1 " + json.dumps(receipt) + "\n")
        self.role_log_selection(log_file)
        self.inventory.unlink()
        with contextlib.redirect_stdout(io.StringIO()) as sealed:
            drwa.seal_live(self.anchor, str(self.node_binary), self.inventory, 1, self.proc_root, session)
        with contextlib.redirect_stdout(io.StringIO()):
            drwa.prepare(self.anchor, self.inventory, sealed.getvalue().strip(), self.output, state)
        record = tomllib.loads(self.output.read_text())
        self.assertEqual(str(self.capture), record["Roles"][0]["Provenance"]["Path"])
        self.assertEqual(sha(retained.read_bytes()), record["Roles"][0]["Provenance"]["SHA256"])
        retained.write_bytes(b"changed after original capture")
        self.output.unlink()
        with self.assertRaisesRegex(drwa.Refusal, "pinned member mismatch"):
            drwa.prepare(self.anchor, self.inventory, sealed.getvalue().strip(), self.output, state)

    def test_recalculated_inventory_without_receipt_is_refused(self):
        content = json.loads(self.inventory.read_text())
        del content["roles"][str(self.role)]["Receipt"]
        self.inventory.write_text(json.dumps(content))
        self.inventory_pin = sha(self.inventory.read_bytes())
        with self.assertRaisesRegex(drwa.Refusal, "missing independently pinned role capture"):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_launcher_selects_persisted_config_only_with_drwa_anchor(self):
        script = Path(__file__).parent / "include" / "config.sh"
        command = f'source "{script}"; nativeDRWARoleConfig validator'
        env = os.environ | {"TESTNETDIR": self.temp.name, "NATIVE_DRWA_CONFIG_VARIANT": "persisted"}
        env.pop("NATIVE_DRWA_STARTUP_RECORD", None)
        env.pop("NATIVE_DRWA_OVERLAY", None)
        denied = subprocess.run(["bash", "-c", command], env=env, capture_output=True, text=True)
        self.assertNotEqual(0, denied.returncode)
        self.assertEqual("", denied.stdout)
        env["NATIVE_DRWA_STARTUP_RECORD"] = self.anchor
        env["NATIVE_DRWA_OVERLAY"] = str(self.config)
        allowed = subprocess.run(["bash", "-c", command], env=env, capture_output=True, text=True)
        self.assertEqual(0, allowed.returncode, allowed.stderr)
        self.assertEqual(str(Path(self.temp.name) / "node/config/config_validator_persisted.toml"), allowed.stdout.strip())
        env["NATIVE_DRWA_CONFIG_VARIANT"] = "original"
        ordinary = subprocess.run(["bash", "-c", command], env=env, capture_output=True, text=True)
        self.assertEqual(0, ordinary.returncode, ordinary.stderr)
        self.assertEqual(str(Path(self.temp.name) / "node/config/config_validator.toml"), ordinary.stdout.strip())


if __name__ == "__main__":
    unittest.main()
