import json
from pathlib import Path
import unittest

from w01_source_consumer_receipt import inventory, packages


class SourceConsumerReceiptTests(unittest.TestCase):
    def setUp(self):
        self.root = Path("/selected")
        self.graph = {
            "a": {"ImportPath": "a", "Dir": "/selected/a", "GoFiles": ["a.go"], "Imports": ["fmt"]},
            "b": {"ImportPath": "b", "Dir": "/selected/b", "GoFiles": ["b.go"], "Imports": ["a"]},
            "cmd": {"ImportPath": "cmd", "Dir": "/selected/cmd", "GoFiles": ["main.go"], "Imports": ["b"]},
            "fmt": {"ImportPath": "fmt", "Dir": "/stdlib/fmt"},
        }
        self.tree = {"a/a.go": "a1", "b/b.go": "b1", "cmd/main.go": "c1"}

    def test_compiled_source_and_transitive_consumers(self):
        old = {**self.tree, "a/a.go": "a0", "removed.go": "old"}
        current = {**self.tree, "a/a_test.go": "test", "doc.md": "doc"}
        graph = packages("\n".join(json.dumps(v) for v in self.graph.values()))
        result = inventory(self.root, graph, old, current)
        self.assertEqual(("a",), result["delta"]["a/a.go"]["active_packages"])
        self.assertEqual(["b", "cmd"], result["delta"]["a/a.go"]["import_consumers"])
        self.assertEqual((), result["delta"]["a/a_test.go"]["active_packages"])
        self.assertEqual({"changed": 1, "added": 2, "removed": 1}, result["status_counts"])
        self.assertEqual(1, result["delta_active_inputs"])
        self.assertEqual(["a/a.go"], result["active_local_packages"]["a"]["inputs"])
        self.assertNotIn("fmt", result["active_local_packages"])

    def test_missing_dependency_duplicate_or_incomplete_refused(self):
        for rows in ([], [self.graph["b"]], [self.graph["a"], self.graph["a"]],
                     [{**self.graph["a"], "Incomplete": True}],
                     [{**self.graph["a"], "Error": {"Err": "bad"}}]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                packages("\n".join(json.dumps(v) for v in rows))

    def test_untracked_build_input_refused(self):
        with self.assertRaises(ValueError):
            inventory(self.root, self.graph, self.tree, {"b/b.go": "b1"})

    def test_cli_binds_subject_and_git_tree(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        import w01_source_consumer_receipt as source

        root = Path.cwd().resolve()
        subject = "a" * 40
        base = "b" * 40
        with TemporaryDirectory() as temp:
            raw = Path(temp) / "input.json"
            raw.write_text(json.dumps({"ImportPath": "pkg", "Dir": str(root / "pkg"),
                                       "GoFiles": ["source.go"]}))
            argv = ["receipt", "--base", base, "--subject", subject, "--go-list", str(raw)]
            old = b"100644 blob old\tpkg/source.go\0"
            new = b"100644 blob new\tpkg/source.go\0"
            with patch("sys.argv", argv), patch.object(source.subprocess, "check_output",
                    side_effect=[subject.encode() + b"\n", b"", old, new]), redirect_stdout(StringIO()) as out:
                source.main()
                result = json.loads(out.getvalue())
            self.assertEqual(subject, result["subject"])
            self.assertEqual(["pkg"], result["delta"]["pkg/source.go"]["active_packages"])
            for answers in ([b"wrong\n"], [subject.encode() + b"\n", b"changed.go\n"]):
                with patch("sys.argv", argv), patch.object(source.subprocess, "check_output",
                        side_effect=answers), self.assertRaisesRegex(ValueError, "selected source tree mismatch"):
                    source.main()
