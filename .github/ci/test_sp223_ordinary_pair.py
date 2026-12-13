import json
import unittest

from sp223_ordinary_pair import compare_streams


def stream(package, tests, package_action="pass"):
    rows = [{"Action": "start", "Package": package}]
    for name, action in tests:
        rows.extend((
            {"Action": "run", "Package": package, "Test": name},
            {"Action": action, "Package": package, "Test": name},
        ))
    rows.append({"Action": package_action, "Package": package})
    return "\n".join(json.dumps(row) for row in rows)


class PairedOrdinaryTest(unittest.TestCase):
    def test_same_outcomes_different_native_observation_refuses(self):
        candidate = stream("p", [("TestOrdinary", "pass")])
        upstream = stream("p", [("TestOrdinary", "pass")])
        marker = json.dumps({"Action": "output", "Package": "p", "Test": "TestOrdinary",
                             "Output": "    file.go:10: SP223_ORDINARY_FOOTPRINT wrapped=128\n"})
        changed = json.dumps({"Action": "output", "Package": "p", "Test": "TestOrdinary",
                              "Output": "    file.go:10: SP223_ORDINARY_FOOTPRINT wrapped=256\n"})
        candidate_lines, upstream_lines = candidate.splitlines(), upstream.splitlines()
        candidate_lines.insert(2, marker)
        upstream_lines.insert(2, changed)
        with self.assertRaises(ValueError):
            compare_streams("\n".join(candidate_lines), "\n".join(upstream_lines))

    def test_same_native_results_pass(self):
        ordinary = stream("p", [("TestOrdinary", "pass"), ("TestOrdinary/sub", "pass")])
        self.assertEqual(compare_streams(ordinary, ordinary), (1, 1))

    def test_different_subtest_result_refuses(self):
        candidate = stream("p", [("TestOrdinary", "pass"), ("TestOrdinary/sub", "pass")])
        upstream = stream("p", [("TestOrdinary", "pass"), ("TestOrdinary/sub", "fail")], "fail")
        with self.assertRaises(ValueError):
            compare_streams(candidate, upstream)

    def test_matching_failure_is_not_equivalence_pass(self):
        failing = stream("p", [("TestOrdinary", "fail")], "fail")
        with self.assertRaises(ValueError):
            compare_streams(failing, failing)

    def test_missing_root_refuses(self):
        candidate = stream("p", [("TestOrdinary", "pass")])
        upstream = stream("p", [])
        with self.assertRaises(ValueError):
            compare_streams(candidate, upstream)

    def test_matching_skip_does_not_receive_pass_credit(self):
        skipped = stream("p", [("TestOrdinary", "skip")])
        with self.assertRaises(ValueError):
            compare_streams(skipped, skipped)

    def test_package_mismatch_refuses(self):
        candidate = stream("candidate", [("TestOrdinary", "pass")])
        upstream = stream("upstream", [("TestOrdinary", "pass")])
        with self.assertRaises(ValueError):
            compare_streams(candidate, upstream)

    def test_race_report_refuses_even_when_exit_is_pass(self):
        ordinary = stream("p", [("TestOrdinary", "pass")])
        lines = ordinary.splitlines()
        lines.insert(2, json.dumps({"Action": "output", "Package": "p",
                                    "Output": "WARNING: DATA RACE\n"}))
        with self.assertRaises(ValueError):
            compare_streams("\n".join(lines), ordinary)

    def test_missing_package_start_refuses(self):
        ordinary = stream("p", [("TestOrdinary", "pass")])
        without_start = "\n".join(ordinary.splitlines()[1:])
        with self.assertRaises(ValueError):
            compare_streams(without_start, ordinary)

    def test_repeated_root_execution_keeps_both_runs(self):
        repeated = stream("p", [("TestOrdinary", "pass"), ("TestOrdinary", "pass")])
        single = stream("p", [("TestOrdinary", "pass")])
        self.assertEqual(compare_streams(repeated, repeated), (1, 0))
        with self.assertRaises(ValueError):
            compare_streams(repeated, single)


if __name__ == "__main__":
    unittest.main()
