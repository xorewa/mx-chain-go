"""Ordinary public receipt source/role/member and typed projection fixtures."""

import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest

import w01_integrated_loader_receipt as integrated
import w01_native_loader_receipt as native
import w01_public_receipt as receiver


def manifest():
    names = (*integrated.READERS, "node/config/gasSchedules/gasScheduleV9.toml",
             integrated.OVERLAY, integrated.FILEGEN)
    members = {name: {"sha256": receiver.digest(name.encode()), "bytes": len(name)}
               for name in names}
    root = "/public-package"
    return {
        "schema": integrated.MANIFEST_SCHEMA, "package_root": root,
        "node": {"commit": "a" * 40, "tree": "b" * 40},
        "frozen_operator": {"canonical_deploy_commit": "c" * 40},
        "native_package_identity": {"sha256": "d" * 64},
        "member_count": len(members), "members": members,
        "overlay_sha256": members[integrated.OVERLAY]["sha256"],
        "roles": [{"id": role, "argv": ["-config", root + "/" + main,
                 "--drwa-config", root + "/" + integrated.OVERLAY]}
                  for role, main in zip(("example-validator", "example-observer"), integrated.MAINS)],
    }


def ordinary_row(main, role):
    # Independent typed fixture, not a native predicate oracle.
    return {
        "MainMember": main, "RoleIDs": [role],
        "EnforcementEpoch": 2, "EpochActivations": {"ExampleEpoch": 1},
        "FlagActivations": {"ExampleFlag": 1}, "FlagFields": {"ExampleFlag": "ExampleEpoch"},
        "RoundActivations": {"ExampleRound": 7},
        "RawRounds": {"ExampleRound": {"Round": "7", "Options": []}},
        "Points": [{"Epoch": 1, "Round": 7, "EpochFlags": {"ExampleFlag": True},
                    "RoundFlags": {"ExampleRound": True}, "AsyncJoint": False,
                    "DrainWindow": False, "EnforcementEnabled": False, "ProcessorV2": True}],
        "ChainParameters": [{"RoundDuration": 4000, "RoundsPerEpoch": 15,
            "MinRoundsBetweenEpochs": 15, "Hysteresis": 0.0, "EnableEpoch": 0,
            "ShardConsensusGroupSize": 2, "ShardMinNumNodes": 2,
            "MetachainConsensusGroupSize": 2, "MetachainMinNumNodes": 2,
            "Adaptivity": False, "Offset": 0}],
        "GasSchedules": [{"StartEpoch": 0, "FileName": "gasScheduleV9.toml"}],
        "AddressConverter": {"Length": 32, "Type": "bech32", "SignatureLength": 64, "Hrp": "erd"},
        "GuardianDelay": 2, "CrawlerCount": 3, "CrawlerOrderedSHA256": "e" * 64,
        "StartInEpoch": True, "ChainID": "ordinary-example",
        "EpochStart": {"MinShuffledOutRestartThreshold": 0.05, "MaxShuffledOutRestartThreshold": 0.25,
                       "MinNumConnectedPeersToStart": 2, "MinNumOfPeersToConsiderBlockValid": 2,
                       "GenesisEpoch": 0},
        "Hasher": {"Type": "blake2b"}, "Marshalizer": {"Type": "gogo protobuf", "SizeCheckDelta": 10},
        "FeeSource": {"GasPerDataByte": "1500", "MinGasPrice": "1000000000",
                      "GasPriceModifier": 0.01, "MaxGasPriceSetGuardian": "2000000000"},
    }


def encode(value):
    return json.dumps(value, sort_keys=True).encode()


def receipt(subject):
    readers = {**integrated.READERS,
               "node/config/gasSchedules/gasScheduleV9.toml": "common.LoadGasScheduleConfig"}
    return {
        "schema": integrated.SCHEMA, "manifest_sha256": receiver.digest(encode(subject)),
        "native_package_identity": subject["native_package_identity"]["sha256"],
        "node_commit": subject["node"]["commit"], "node_tree": subject["node"]["tree"],
        "deploy_commit": subject["frozen_operator"]["canonical_deploy_commit"],
        "filegen_sha256": subject["members"][integrated.FILEGEN]["sha256"],
        "e05_overlay_sha256": subject["overlay_sha256"],
        "checks": [{"member": name, "loader": loader, **subject["members"][name]}
                   for name, loader in readers.items()],
        "e05": [ordinary_row(main, role) for main, role in zip(
            integrated.MAINS, ("example-validator", "example-observer"))],
    }


def static(subject):
    return {"selected_source_tuple": {"node": subject["node"]["commit"],
        "builder": subject["frozen_operator"]["canonical_deploy_commit"],
        "proxy": "1" * 40, "runner_material": "2" * 40},
        "node_tree": subject["node"]["tree"], "manifest_sha256": receiver.digest(encode(subject)),
        "native_identity": subject["native_package_identity"]["sha256"],
        "role_count": len(subject["roles"]), "member_count": subject["member_count"]}


class IntegratedPublicReceiptTests(unittest.TestCase):
    def setUp(self):
        self.origin = manifest()
        self.static = static(self.origin)
        self.current = copy.deepcopy(self.origin)
        self.current["frozen_operator"]["canonical_deploy_commit"] = "f" * 40
        self.current["native_package_identity"]["sha256"] = "f" * 64
        self.current["members"][integrated.FILEGEN]["sha256"] = "f" * 64
        self.actual = receipt(self.current)

    def receive(self, subject=None, actual=None, origin=True):
        subject = self.current if subject is None else subject
        actual = self.actual if actual is None else actual
        return receiver.receive(self.static, "s", integrated_receipt=(
            actual, receiver.digest(encode(actual)), subject, receiver.digest(encode(subject)),
            self.origin if origin else None, receiver.digest(encode(self.origin)) if origin else None))

    def test_distinct_package_native_values_remain_offline(self):
        self.actual["e05"][0]["Other"] = "not projected"
        data = self.receive()
        obs = data["offline_integrated_public_loader_receipt"]
        self.assertFalse(obs["same_static_package"])
        self.assertEqual(obs["origin_manifest_sha256"], self.static["manifest_sha256"])
        self.assertEqual(obs["producer_deploy"], "f" * 40)
        self.assertEqual(obs["role_count"], 2)
        self.assertEqual(obs["checked_public_member_count"], len(self.actual["checks"]))
        row = obs["role_groups"][integrated.MAINS[0]]
        self.assertEqual(row["chain_parameters"][0]["RoundDuration"], 4000)
        self.assertEqual(row["typed_observations"][0], self.actual["e05"][0]["Points"][0])
        self.assertEqual(row["fee_source"]["GasPerDataByte"], "1500")
        self.assertNotIn("Other", row)
        self.assertNotIn("example-validator", json.dumps(data))
        self.assertNotIn("/public-package", json.dumps(data))
        self.assertIsNone(obs["runtime_qualification"])
        self.assertIsNone(obs["source_admission"])
        self.assertTrue(all(value is None for value in data["remaining_required_evidence"].values()))

    def test_same_package_and_legacy_behavior(self):
        data = self.receive(self.origin, receipt(self.origin), origin=False)
        self.assertTrue(data["offline_integrated_public_loader_receipt"]["same_static_package"])
        self.assertIsNone(data["offline_integrated_public_loader_receipt"]["origin_manifest_sha256"])
        legacy = receiver.receive(self.static, "s")
        self.assertNotIn("offline_integrated_public_loader_receipt", legacy)
        self.assertEqual({k:v for k,v in data.items() if k != "offline_integrated_public_loader_receipt"}, legacy)

    def test_extended_static_census_binds_both_service_main_readers(self):
        service_readers = {
            "proxy/config/config.toml": "proxy/config.LoadMainConfig",
            "seednode/config/config.toml": "seednode/configreader.LoadMainConfig",
        }
        subject = manifest()
        for name in service_readers:
            subject["members"][name] = {"sha256": receiver.digest(name.encode()), "bytes": len(name)}
        subject["member_count"] = len(subject["members"])
        actual = receipt(subject)
        for name, owner in service_readers.items():
            actual["checks"].append({"member": name, "loader": owner, **subject["members"][name]})
        current_static = static(subject)
        # Independently supplied census; never infer it from the loader receipt.
        current_static["public_loader_count"] = len(integrated.READERS) + 3
        def consume(candidate=actual):
            return receiver.receive(current_static, "s", integrated_receipt=(
                candidate, receiver.digest(encode(candidate)), subject,
                receiver.digest(encode(subject)), None, None))
        observed = consume()["offline_integrated_public_loader_receipt"]
        self.assertEqual(observed["checked_public_member_count"], current_static["public_loader_count"])
        self.assertIsNone(observed["runtime_qualification"])
        self.assertIsNone(observed["source_admission"])
        for name in service_readers:
            for mutation in ("missing", "owner", "digest", "bytes", "repeat"):
                with self.subTest(name=name, mutation=mutation):
                    modified = copy.deepcopy(actual)
                    row = next(x for x in modified["checks"] if x["member"] == name)
                    if mutation == "missing":
                        modified["checks"].remove(row)
                    elif mutation == "owner":
                        row["loader"] = "common.LoadMainConfig"
                    elif mutation == "digest":
                        row["sha256"] = "0" * 64
                    elif mutation == "bytes":
                        row["bytes"] += 1
                    else:
                        modified["checks"].append(row.copy())
                    with self.assertRaises(native.NativeLoaderReceiptError):
                        consume(modified)
        for count in (None, True, len(integrated.READERS) + 2):
            current_static["public_loader_count"] = count
            with self.assertRaises(native.NativeLoaderReceiptError):
                consume()
        # Historic static receipt without an expanded declaration keeps its
        # exact old semantics, even when service files were already present.
        del current_static["public_loader_count"]
        with self.assertRaises(native.NativeLoaderReceiptError):
            consume()
        self.assertEqual(consume(receipt(subject))["offline_integrated_public_loader_receipt"]
                         ["checked_public_member_count"], len(integrated.READERS) + 1)
        current_static["public_loader_count"] = len(integrated.READERS) + 1
        self.assertEqual(consume(receipt(subject))["offline_integrated_public_loader_receipt"]
                         ["checked_public_member_count"], len(integrated.READERS) + 1)

    def test_receipt_pairs_and_actual_cli_dispatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = []
            for option, value in (("static", self.static), ("integrated-loader-receipt", self.actual),
                                  ("integrated-loader-manifest", self.current),
                                  ("integrated-loader-origin-manifest", self.origin)):
                path = Path(tmp) / option
                raw = encode(value)
                path.write_bytes(raw)
                args.extend(["--" + option, str(path), "--" + option + "-sha256", receiver.digest(raw)])
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(receiver.main(args), 0)
            self.assertEqual(json.loads(stdout.getvalue())["offline_integrated_public_loader_receipt"]["role_count"], 2)
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                receiver.main(args[:-2])

    def test_ordinary_unbound_or_incomplete_records(self):
        with self.assertRaises(native.NativeLoaderReceiptError):
            self.receive(origin=False)
        for field in ("Points", "RoleIDs", "ChainParameters", "AddressConverter"):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.actual)
                changed["e05"][0].pop(field)
                with self.assertRaises(native.NativeLoaderReceiptError):
                    self.receive(actual=changed)
        extra = copy.deepcopy(self.actual)
        extra["checks"].pop()
        with self.assertRaises(native.NativeLoaderReceiptError):
            self.receive(actual=extra)


if __name__ == "__main__":
    unittest.main()
