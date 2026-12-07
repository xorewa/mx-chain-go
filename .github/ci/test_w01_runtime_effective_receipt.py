import copy
import json
import unittest

from w01_native_loader_receipt import NativeLoaderReceiptError
from w01_runtime_effective_receipt import epoch_metric_fields, reconcile_runtime, role_endpoints


class RuntimeReceiptTests(unittest.TestCase):
    def setUp(self):
        self.names = ["validator0", "observer0"]
        self.manifest = {
            "roles": [{"id": name, "argv": ["-rest-api-interface", f"127.0.0.1:{9000+i}"]}
                      for i, name in enumerate(self.names)],
            "termui": {"target_endpoint": "127.0.0.1:9001"},
            "gas_schedule": {"generated_sha256": "a"*64, "section_sha256": "b"*64,
                             "active_file": "/public/gas.toml"},
        }
        self.mapping = epoch_metric_fields(
            "app.SetUInt64Value(common.MetricGas, uint64(enableEpochs.GasPriceModifierEnableEpoch))",
            'MetricGas = "erd_gas_enable_epoch"')
        self.loader = {"e05": [{
            "RoleIDs": self.names,
            "ChainID": "local",
            "EpochActivations": {"GasPriceModifierEnableEpoch": 1},
            "FeeSource": {"GasPerDataByte": "1500", "MinGasPrice": "1000", "GasPriceModifier": .01},
            "ChainParameters": [{"EnableEpoch": ep, "RoundDuration": duration, "RoundsPerEpoch": rounds,
                                 "ShardConsensusGroupSize": 2, "MetachainConsensusGroupSize": 2}
                                for ep, duration, rounds in [(0, 4000, 15), (2, 600, 100)]],
        }]}
        self.responses = [self.response("validator", 0), self.response("observer", 0)]
        self.final = self.response("observer", 2)
        self.gas = {"expected_sha256": "a"*64, "expectation": "carrier section "+"b"*64,
                    "roles": [{"role": name, "carrier_section": True, "sha256": "a"*64,
                               "file": "/public/gas.toml"} for name in self.names]}
        self.phases = {"start_inside_window": True, "results": [
            {"name": name, "exit": 0} for name in
            ("preflight", "gascheck", "start", "health", "status", "shutdown")]}

    @staticmethod
    def response(mode, epoch):
        duration, rounds = (600, 100) if epoch >= 2 else (4000, 15)
        return {"error": "", "code": "successful", "data": {"metrics": {
            "erd_node_type": mode, "erd_epoch_number": epoch, "erd_chain_id": "local",
            "erd_gas_enable_epoch": 1, "erd_min_gas_price": 1000, "erd_gas_per_data_byte": 1500,
            "erd_round_duration": duration, "erd_round_time": duration, "erd_rounds_per_epoch": rounds,
            "erd_shard_consensus_group_size": 2, "erd_meta_consensus_group_size": 2,
            "erd_gas_price_modifier": "0.01" if epoch else "1", "erd_shard_id": 1,
            "erd_num_shards_without_meta": 3, "erd_app_version": "version"}}}

    def metrics(self, response):
        return response["data"]["metrics"]

    def receipt(self, extra=""):
        lines = [f"{name[:-1]} {9000+i} {json.dumps(response)}"
                 for i, (name, response) in enumerate(zip(self.names, self.responses))]
        return reconcile_runtime(self.manifest, self.loader, "\n".join(lines)+"\n"+extra,
                                 json.dumps(self.final), self.gas, self.phases, self.mapping)

    def test_two_roles_and_transition(self):
        result = self.receipt("unrelated health output")
        self.assertEqual(set(result["role_metrics"]), set(self.names))
        self.assertEqual(result["final_status"]["role"], "observer0")
        self.assertEqual(result["final_status"]["metrics"]["erd_round_duration"], 600)
        self.assertEqual(result["role_metrics"]["validator0"]["erd_round_duration"], 4000)
        self.assertEqual(result["native_epoch_metric_field_count"], 1)
        self.assertEqual(set(result["prelaunch_gascheck"]), set(self.names))

    def test_invalid_metric_source(self):
        for source in ("", "SetUInt64Value(common.MetricMissing, uint64(enableEpochs.X))",
                       "SetUInt64Value(common.MetricGas, uint64(enableEpochs.X)) "*2):
            with self.subTest(source=source), self.assertRaises(NativeLoaderReceiptError):
                epoch_metric_fields(source, 'MetricGas = "erd_gas"')

    def test_incomplete_and_duplicate_observations(self):
        entry = self.responses.pop()
        with self.assertRaises(NativeLoaderReceiptError):
            self.receipt()
        self.responses.append(entry)
        with self.assertRaises(NativeLoaderReceiptError):
            self.receipt("observer 9001 "+json.dumps(entry))

    def test_mismatched_effective_values(self):
        for name, value in [("erd_round_duration", 4000), ("erd_gas_enable_epoch", 2),
                            ("erd_gas_price_modifier", "1"), ("erd_node_type", "validator"),
                            ("erd_shard_id", 2), ("erd_app_version", "other"), ("erd_epoch_number", -1)]:
            before = copy.deepcopy(self.final)
            self.metrics(self.final)[name] = value
            with self.subTest(name=name), self.assertRaises(NativeLoaderReceiptError):
                self.receipt()
            self.final = before

    def test_bad_source_role_or_phase(self):
        self.phases["results"][3]["exit"] = 1
        with self.assertRaises(NativeLoaderReceiptError):
            self.receipt()
        self.phases["results"][3]["exit"] = 0
        self.manifest["termui"]["target_endpoint"] = "127.0.0.1:9002"
        with self.assertRaises(NativeLoaderReceiptError):
            self.receipt()
        self.manifest["roles"][1]["argv"] = self.manifest["roles"][0]["argv"]
        with self.assertRaises(NativeLoaderReceiptError):
            role_endpoints(self.manifest)

    def test_invalid_gas_and_group(self):
        self.gas["roles"][0]["sha256"] = "c"*64
        with self.assertRaises(NativeLoaderReceiptError):
            self.receipt()
        self.gas["roles"][0]["sha256"] = "a"*64
        self.gas["roles"].pop()
        with self.assertRaises(NativeLoaderReceiptError):
            self.receipt()
        self.loader["e05"][0]["RoleIDs"] = ["validator0", "validator0"]
        with self.assertRaises(NativeLoaderReceiptError):
            self.receipt()

    def test_rejected_runtime_response(self):
        self.final["code"] = "error"
        with self.assertRaises(NativeLoaderReceiptError):
            self.receipt()
