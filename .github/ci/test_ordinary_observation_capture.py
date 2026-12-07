"""Synthetic non-protocol observation fixture tests."""
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import ordinary_observation_capture as capture
from ordinary_equivalence_receipt import OBSERVATION_FIELDS, compare_observations


class ObservationCaptureTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.manifest = {
            "schema": "ordinary-capture-manifest-v1", "supplier": "test_scoped",
            "prestate": self.ref("prestate", b"initial presentation"),
            "operations": ["first", "second"],
            "steps": [self.step("first"), self.step("second")],
        }

    def ref(self, name, raw):
        (self.base / name).write_bytes(raw)
        return {"file": name, "sha256": hashlib.sha256(raw).hexdigest()}

    def step(self, name):
        return {"id": name, **{field: self.ref(name + "-" + field, (name + ":" + field).encode())
                              for field in OBSERVATION_FIELDS},
                "witness": None}

    def test_capture_matches_consumer(self):
        a = capture.capture(self.manifest, self.base)
        self.assertEqual("test_scoped", a["supplier"])
        self.assertEqual(self.manifest["prestate"]["sha256"], a["prestate_sha256"])
        for source, output in zip(self.manifest["steps"], a["steps"]):
            self.assertEqual(source["id"], output["id"])
            self.assertIsNone(output["witness"])
            for field in OBSERVATION_FIELDS:
                self.assertEqual(source[field]["sha256"], output[field])
        b = capture.capture(self.manifest, self.base)
        comparison = compare_observations({"exit": 0, "observation": a},
                                          {"exit": 0, "observation": b},
                                          self.manifest["operations"])
        self.assertTrue(comparison["normative_equal"])
        self.assertIsNone(comparison["steps"][0]["witness_equal"])

    def test_explicit_empty_bytes_are_not_missing(self):
        self.manifest["steps"][0]["events"] = self.ref("empty-events", b"")
        self.manifest["steps"][0]["witness"] = self.ref("optional-witness", b"witness")
        result = capture.capture(self.manifest, self.base)
        self.assertEqual(hashlib.sha256(b"").hexdigest(), result["steps"][0]["events"])
        self.assertEqual(hashlib.sha256(b"witness").hexdigest(), result["steps"][0]["witness"])

    def test_missing_or_mismatched_fields_do_not_produce_observation(self):
        for change in ("schema", "supplier", "roster", "omission", "order", "field",
                       "changed", "reused", "extra"):
            with self.subTest(change=change):
                item = copy.deepcopy(self.manifest)
                if change == "schema":
                    item["schema"] = "unknown"
                elif change == "supplier":
                    item["supplier"] = "unknown"
                elif change == "roster":
                    item["operations"] = ["first", "first"]
                elif change == "omission":
                    item["steps"].pop()
                elif change == "order":
                    item["steps"].reverse()
                elif change == "field":
                    del item["steps"][0]["gas"]
                elif change == "changed":
                    item["steps"][0]["events"]["sha256"] = "0" * 64
                elif change == "reused":
                    item["steps"][0]["events"] = item["prestate"]
                else:
                    item["steps"][0]["extra"] = 1
                with self.assertRaises(ValueError):
                    capture.capture(item, self.base)

    def test_cli_outputs_digests_only_and_keeps_scope(self):
        path = self.base / "manifest.json"
        path.write_text(json.dumps(self.manifest))
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            capture.main(["--manifest", str(path)])
        result = json.loads(stream.getvalue())
        self.assertEqual("test_scoped", result["supplier"])
        self.assertNotIn("initial presentation", stream.getvalue())
        path.write_text('{"schema":"duplicate","schema":"duplicate"}')
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                capture.main(["--manifest", str(path)])
            self.assertEqual(1, ctx.exception.code)
            self.assertEqual("", out.getvalue())


if __name__ == "__main__":
    unittest.main()
