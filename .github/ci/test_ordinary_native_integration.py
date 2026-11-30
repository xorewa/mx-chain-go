"""Exercise the native integration wrapper's real roster preflight without Go tests."""
import json
import pathlib
import subprocess
import tempfile
import unittest


CI = pathlib.Path(__file__).resolve().parent
ROOT = CI.parents[1]
ROSTER = pathlib.Path(".github/coverage/ordinary/standard-token/roster.json")
SELECTORS = pathlib.Path(".github/coverage/ordinary/node-direct-race/selectors-r28.json")


class OrdinaryNativeIntegrationRosterTests(unittest.TestCase):
    def run_preflight(self, roster, selectors):
        # Execute the exact shell/Python roster section of the production runner.
        script = (CI / "ordinary_native_integration.sh").read_text()
        preflight = script[script.index("roster="):script.index("\nrun_group()")]
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            for path, data in ((ROSTER, roster), (SELECTORS, selectors)):
                dest = root / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(json.dumps(data))
            return subprocess.run(
                ["bash", "-euc", preflight + '\nprintf "%s\\n" "$coverpkgs"'],
                cwd=root, capture_output=True, text=True,
            )

    def test_current_complete_roster_and_rejected_mismatches(self):
        roster = json.loads((ROOT / ROSTER).read_text())
        selectors = json.loads((ROOT / SELECTORS).read_text())
        self.assertIn("github.com/multiversx/mx-chain-go/process/guardian", roster["node"])
        self.assertEqual(35, len(roster["node"]))
        self.assertEqual(35, len(selectors["packages"]))
        good = self.run_preflight(roster, selectors)
        self.assertEqual(0, good.returncode, good.stderr)
        self.assertEqual(roster["node"], good.stdout.strip().split(","))
        cases = {
            "old34": roster["node"][:-1],
            "duplicate": roster["node"] + roster["node"][:1],
            "foreign": roster["node"][:-1] + ["github.com/example/foreign"],
            "empty": [],
        }
        for label, nodes in cases.items():
            with self.subTest(label=label):
                result = self.run_preflight({**roster, "node": nodes}, selectors)
                self.assertNotEqual(0, result.returncode)
                self.assertIn("invalid Node roster", result.stderr)
                self.assertEqual("", result.stdout)
        dup = {**selectors, "packages": selectors["packages"] + selectors["packages"][:1]}
        result = self.run_preflight(roster, dup)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("invalid Node roster", result.stderr)


if __name__ == "__main__":
    unittest.main()
