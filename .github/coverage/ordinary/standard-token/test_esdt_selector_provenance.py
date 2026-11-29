"""Inert tests of the supplemental ordinary representation reporting contract."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

import attribution as a

ORDINARY = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "esdt_diagnostic", ORDINARY / "node-direct-race/diagnostic.py")
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)


class ESDTSelectorTests(unittest.TestCase):
    def test_exact_supplemental_producer_reader_agree(self):
        raw = (ORDINARY / "node-direct-race/selectors-r28.json").read_bytes()
        manifest = json.loads(raw)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), d.SELECTORS)
        self.assertEqual(d.SELECTORS, a.RACE_SELECTORS)
        package = next(p for p in manifest["packages"] if p["package"] == "vm/systemSmartContracts")
        expected = package["roots"] + package["supplemental_roots"]
        self.assertEqual(24, len(set(expected)))
        self.assertEqual(181, sum(len(d.effective_roots(manifest, p)) for p in manifest["packages"]))
        self.assertEqual(570, sum(len(roots) for p in manifest["packages"]
                                  for roots, _ in d.selection_groups(manifest, p))
                                  - sum(len(p.get("ordinary_error_roots", [])) for p in manifest["packages"]))
        self.assertEqual(594, sum(len(roots) for p in manifest["packages"] for roots, _ in d.selection_groups(manifest, p)))
        self.assertEqual(84, sum(len(d.effective_roots(manifest, p)) -
                                 (len(p.get("supplemental_roots", [])) if p["package"] == "node" else 0)
                                 for p in manifest["packages"] if p["package"] not in d.NOMINAL_AREA_REVIEWS and p["package"] not in {"state", "process/economics", "node/external/transactionAPI", "outport/process/transactionsfee"}))
        self.assertEqual(35, sum(len(d.effective_roots(manifest, p)) -
                                 (len(p.get("supplemental_roots", [])) if p["package"] in {"dblookupext/esdtSupply", "node"} else 0)
                                 for p in manifest["packages"] if p["package"] not in d.NOMINAL_AREA_REVIEWS and p["package"] not in ({"dblookupext", "state/accounts"} | {"state", "process/economics", "node/external/transactionAPI", "outport/process/transactionsfee"})))
        with tempfile.TemporaryDirectory() as tmp:
            checkout = Path(tmp)
            source = checkout / "sample.go"
            source.write_text("package sample\n")
            census = checkout / ".github/coverage/ordinary/node-direct-r25.json"
            census.parent.mkdir(parents=True)
            census.write_text("{}\n")
            manifest["files"] = {"sample.go": d.digest(source.read_bytes())}
            manifest["census_sha256"] = d.digest(census.read_bytes())
            calls = {}

            def runner(_root, _raw, name, roots, subtests=None):
                calls[name] = (roots, subtests)
                return {d.MODULE + "/" + name + "/sample.go:1.1,2.1": (1, 1)}

            d.produce(checkout, checkout / "output", manifest, "f" * 40, runner)
            self.assertEqual(183, len(package["ordinary_native_esdt_roots"]))
            expected += package["ordinary_native_esdt_roots"]
            expected += package["ordinary_config_report_roots"]
            self.assertEqual((expected, None), calls[package["package"]])
            self.assertEqual(34, len(calls))
            self.assertEqual(8, len([c for c in calls if c not in d.NOMINAL_AREA_REVIEWS and c not in {"state", "process/economics", "node/external/transactionAPI", "outport/process/transactionsfee"}]))
            self.assertEqual(6, len([c for c in calls if c not in d.NOMINAL_AREA_REVIEWS and c not in ({"dblookupext", "state/accounts"} | {"state", "process/economics", "node/external/transactionAPI", "outport/process/transactionsfee"})]))
            manifest["census_sha256"] = a.NODE_CENSUS
            roots, verified = a.selector_lock(checkout, manifest)
            self.assertTrue(verified)
            self.assertEqual(expected, roots[a.report.NODE + "/" + package["package"]])

    def test_full_esdt_weights_and_no_coordinate_double_count(self):
        raw = (ORDINARY / "node-direct-r25.json").read_bytes()
        self.assertEqual(a.NODE_CENSUS, hashlib.sha256(raw).hexdigest())
        functions = json.loads(raw)["functions"]
        esdt = [f for f in functions if f["source"] == "vm/systemSmartContracts/esdt.pb.go"]
        blocks = [b for f in esdt for b in f["blocks"]]
        keys = {(tuple(b["start"]), tuple(b["end"])) for b in blocks}
        self.assertEqual((115, 1423, 2021),
                         (len(esdt), len(keys), sum(b["statements"] for b in blocks)))
        self.assertEqual(len(keys), len(blocks))
        self.assertEqual((393, 4823), (len(functions[:393]), sum(
            b["statements"] for f in functions[:393] for b in f["blocks"])))
        self.assertEqual((360, 4662), (len(functions[:360]), sum(
            b["statements"] for f in functions[:360] for b in f["blocks"])))
        self.assertEqual((307, 4238), (len(functions[:307]), sum(
            b["statements"] for f in functions[:307] for b in f["blocks"])))
        self.assertEqual((129, 2123), (len(functions[:129]), sum(
            b["statements"] for f in functions[:129] for b in f["blocks"])))
