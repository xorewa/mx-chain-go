import copy
import os
import unittest
from pathlib import Path
from reconcile_first_consumer import build, validate, scope

class TestSourceScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(os.environ["DRWA_PROGRAMME_ROOT"])
        cls.expected = build(cls.root)

    def test_literal_scope(self):
        self.assertEqual("literal-within-own-item", scope("First use", "Before First use", "row"))
        self.assertEqual("literal-within-own-qualification-row", scope("First use", "item", "Before First use"))
        self.assertEqual("not-owned-text-retain-as-cross-reference-only", scope("First use", "other", "row"))

    def test_complete_readback(self):
        self.assertTrue(validate(self.root, self.expected))
        self.assertEqual(90, len(self.expected["audit10"]))
        self.assertEqual(54, len({r["binding"] for r in self.expected["audit10"]}))

    def test_document_scope_is_exact(self):
        changed = copy.deepcopy(self.expected)
        entry = next(r for r in changed["audit10"] if r["disposition"].startswith("not-owned"))
        entry["disposition"] = "literal-within-own-item"
        with self.assertRaises(ValueError):
            validate(self.root, changed)

    def test_closure_condition_is_retained(self):
        changed = copy.deepcopy(self.expected)
        del changed["cn3"]["required_condition"]
        with self.assertRaises(ValueError):
            validate(self.root, changed)

if __name__ == "__main__":
    unittest.main()
