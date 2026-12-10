import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import default_production_purity as purity


class PurityRatchetTests(unittest.TestCase):
    def test_graph_decoder(self):
        self.assertEqual(
            [{"ImportPath": "a"}, {"ImportPath": "b"}],
            list(purity.decode_graph(' \n' + json.dumps({"ImportPath": "a"}) + '\n' +
                                     json.dumps({"ImportPath": "b"}) + '\n')),
        )
        with self.assertRaises(json.JSONDecodeError):
            list(purity.decode_graph('{} bad'))

    def test_compiled_scope_and_linked_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "detached.go").write_text("// Synthetic qualification\npackage drwa\nfunc privateFixture() {}\n")
            (root / "holderFinalDecisionReader.go").write_text("package drwa\nfunc boundedReader() {}\n")
            (root / "ordinary.go").write_text("package drwa\nfunc ordinaryOperation() {}\n")
            (root / "excludedSynthetic.go").write_text("package drwa\n")
            pkg = purity.MODULE + "/process/drwa"
            graph = [{"ImportPath": pkg, "Dir": tmp,
                      "GoFiles": ["detached.go", "holderFinalDecisionReader.go", "ordinary.go"],
                      "IgnoredGoFiles": ["excludedSynthetic.go"]}]
            records, selected = purity.inventory(graph)
            self.assertEqual({"package\t" + pkg, "file\t" + pkg + "/detached.go",
                              "file\t" + pkg + "/holderFinalDecisionReader.go"}, records)
            self.assertEqual({"detached.go", "holderFinalDecisionReader.go"},
                             {Path(src["path"]).name for src in selected})
            self.assertTrue(all(src["import_path"] == pkg for src in selected))
            # A new compiled path is an addition even without a linked symbol.
            (root / "newLocalnetFixture.go").write_text("package drwa\n")
            graph[0]["GoFiles"].append("newLocalnetFixture.go")
            updated, _ = purity.inventory(graph)
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(1, purity.compare(records, updated))
            self.assertIn("ADDED\tfile\t" + pkg + "/newLocalnetFixture.go", stdout.getvalue())

    def test_unattributed_names_retained_only_if_linked(self):
        definitions = {"known": {"file": "selected.go", "line": 1, "kind": "declaration"}}
        nm = "100 r unresolved\n200 T known\n         U absent\n300 T unrelated\n"
        retained = purity.retain_unattributed(nm, definitions, ["absent", "known", "unresolved"])
        self.assertEqual({"known", "unresolved"}, set(retained))
        self.assertEqual("selected.go", retained["known"]["file"])
        self.assertEqual("legacy linked name; attribution unresolved", retained["unresolved"]["kind"])
        with self.assertRaises(ValueError):
            purity.retain_unattributed(nm, {}, ["unresolved", "unresolved"])

    def test_exact_set_and_removal_reporting(self):
        a, b = "symbol\ta", "file\tb"
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(0, purity.compare({a, b}, {a, b}))
            self.assertEqual(2, purity.compare({a, b}, {a}))
            self.assertEqual(1, purity.compare({a}, {b}))
        self.assertIn("REMOVED\t" + b, stdout.getvalue())
        self.assertIn("ADDED\t" + b, stdout.getvalue())
        self.assertIn("REMOVED\t" + a, stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
