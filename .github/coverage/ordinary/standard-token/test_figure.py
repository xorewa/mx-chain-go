"""Tests of the full-roster figure, separate from the legacy attribution tests."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import figure


class FigureTests(unittest.TestCase):
    def test_bound_profile_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "coverage-input.cover"
            profile.write_text("mode: atomic\nexample/p/p.go:1.1,1.2 1 1\n")
            subject = "a" * 40
            receipt = {"subject": subject, "status": "bound", "profile_before": "absent",
                       "primary_outcome": "success",
                       "profile_sha256": hashlib.sha256(profile.read_bytes()).hexdigest()}
            (root / "input.json").write_text(json.dumps(receipt))
            self.assertEqual(figure.primary_profile(root, subject), profile)
            self.assertEqual(figure.profile_packages(profile), {"example/p"})
            # Ordinary measurement from another selected build is not current.
            with self.assertRaises(ValueError):
                figure.primary_profile(root, "b" * 40)
            previous_receipt = dict(receipt)
            previous_receipt.pop("subject")
            (root / "input.json").write_text(json.dumps(previous_receipt))
            with self.assertRaises(ValueError):
                figure.primary_profile(root, subject)
            (root / "input.json").write_text(json.dumps(receipt))
            profile.write_text("mode: atomic\n")
            with self.assertRaises(ValueError):
                figure.primary_profile(root, subject)

    def test_failed_primary_runs_complete_independent_node_roster(self):
        packages = figure.roster()["node"]
        subject = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            receipt = {"subject": subject, "profile_before": "absent",
                       "primary_outcome": "failure", "status": "unavailable",
                       "reason": "primary_not_successful", "profile_sha256": None}
            (root / "input.json").write_text(json.dumps(receipt))
            current = root / "node-independent.cover"
            current.write_text("mode: atomic\n" + "".join(
                package + "/fixture.go:1.1,1.2 1 1\n" for package in packages))
            with patch.object(figure, "run_tests", return_value=current) as run, \
                 patch.object(figure, "primary_profile") as primary:
                self.assertEqual(figure.node_profiles_for_measurement(root, subject, packages, root),
                                 ([current], [], "independent_full_roster"))
                run.assert_called_once_with(packages, root, "node-independent")
                primary.assert_not_called()
            # Missing or extra profile packages cannot receive complete-roster credit.
            for rows in (packages[:-1], packages + ["example/extra"]):
                current.write_text("mode: atomic\n" + "".join(
                    package + "/fixture.go:1.1,1.2 1 1\n" for package in rows))
                with patch.object(figure, "run_tests", return_value=current), self.assertRaises(ValueError):
                    figure.node_profiles_for_measurement(root, subject, packages, root)
            import subprocess
            with patch.object(figure, "run_tests", side_effect=subprocess.CalledProcessError(1, "go")), \
                 self.assertRaises(subprocess.CalledProcessError):
                figure.node_profiles_for_measurement(root, subject, packages, root)

    def test_failed_primary_fallback_rejects_unbound_or_stale_provenance(self):
        subject = "a" * 40
        valid = {"subject": subject, "profile_before": "absent",
                 "primary_outcome": "failure", "status": "unavailable",
                 "reason": "primary_not_successful", "profile_sha256": None}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, value in (("subject", "b" * 40), ("profile_before", "present"),
                                ("primary_outcome", "skipped"), ("status", "unknown"),
                                ("reason", "current_profile_absent"), ("profile_sha256", "c" * 64)):
                with self.subTest(field=name):
                    (root / "input.json").write_text(json.dumps(dict(valid, **{name: value})))
                    with patch.object(figure, "run_tests") as run, self.assertRaises(ValueError):
                        figure.node_profiles_for_measurement(root, subject, figure.roster()["node"], root)
                    run.assert_not_called()
            (root / "input.json").write_text(json.dumps(valid))
            (root / "coverage-input.cover").write_text("stale input")
            with patch.object(figure, "run_tests") as run, self.assertRaisesRegex(ValueError, "unexpectedly"):
                figure.node_profiles_for_measurement(root, subject, figure.roster()["node"], root)
            run.assert_not_called()
            self.assertEqual((root / "coverage-input.cover").read_text(), "stale input")

    def test_bound_primary_preserves_supplement_measurement(self):
        subject = "a" * 40
        packages = figure.roster()["node"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "coverage-input.cover"
            profile.write_text("mode: atomic\n" + "".join(
                package + "/fixture.go:1.1,1.2 1 1\n" for package in packages[:-1]))
            receipt = {"subject": subject, "status": "bound", "profile_before": "absent",
                       "primary_outcome": "success", "profile_sha256": figure.digest(profile)}
            (root / "input.json").write_text(json.dumps(receipt))
            supplement = root / "node-supplement-0.cover"
            with patch.object(figure, "run_tests", return_value=supplement) as run:
                self.assertEqual(figure.node_profiles_for_measurement(root, subject, packages, root),
                                 ([profile, supplement], packages[-1:], "bound_primary"))
                run.assert_called_once_with(packages[-1:], root, "node-supplement-0", coverpkg=packages[-1])

    def test_measurement_requires_selected_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = SimpleNamespace(subject="a" * 40, output=root / "output",
                                   normal_dir=root / "unused")
            with patch.object(figure.subprocess, "check_output", return_value="b" * 40 + "\n"):
                with self.assertRaisesRegex(ValueError, "selected checkout"):
                    figure.measure(args)
            self.assertFalse(args.output.exists())

    def test_exact_roster_conservation_and_threshold(self):
        subject = "a" * 40
        result = {"subject": subject}
        for group, packages in figure.roster().items():
            result[group] = {"covered": len(packages), "total": 2 * len(packages),
                             "packages": [{"package": p, "covered": 1, "total": 2,
                                           "below_90": [{"file": "x.go", "line": 1,
                                                         "name": "f", "covered": 1, "total": 2}]}
                                          for p in packages]}
        result["aggregate"] = {"covered": 40, "total": 80}
        figure.validate(result, subject)
        self.assertEqual(figure.decode_summary(figure.encode_summary(result)), result)
        for mutation in ("subject", "roster", "aggregate", "threshold"):
            bad = copy.deepcopy(result)
            if mutation == "subject":
                bad["subject"] = "b" * 40
            elif mutation == "roster":
                bad["node"]["packages"].pop()
            elif mutation == "aggregate":
                bad["aggregate"]["covered"] += 1
            else:
                bad["common"]["packages"][0]["below_90"][0]["covered"] = 2
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                figure.validate(bad, subject)

    def test_owner_scope_is_exact_file_filter_and_ranked_gaps(self):
        subject = "a" * 40
        result = {"schema": "standard-token-figure-v2", "subject": subject}
        for group, module in (("node", figure.NODE), ("common", figure.COMMON)):
            rows = []
            for pkg in figure.roster()[group]:
                prefix = pkg.removeprefix(module).lstrip("/")
                prefix = prefix + "/" if prefix else ""
                files = [{"file": prefix + "keep.go", "covered": 8, "total": 10},
                         {"file": prefix + "generated.pb.go", "covered": 1, "total": 20},
                         {"file": prefix + "near.pb.go.extra.go", "covered": 1, "total": 2}]
                if prefix == "vm/systemSmartContracts/":
                    files += [{"file": prefix + name, "covered": 0, "total": 100}
                              for name in figure.SCOPED_EXCLUSIONS]
                    files += [{"file": prefix + "staking_extra.go", "covered": 0, "total": 9}]
                else:
                    files += [{"file": prefix + "staking.go", "covered": 0, "total": 3}]
                rows.append({"package": pkg, "files": files,
                             "covered": sum(f["covered"] for f in files),
                             "total": sum(f["total"] for f in files),
                             "below_90": [dict(f, name="f", line=1) for f in files]})
            result[group] = {"covered": sum(r["covered"] for r in rows),
                             "total": sum(r["total"] for r in rows), "packages": rows}
        result["aggregate"] = {k: sum(result[g][k] for g in ("node", "common"))
                               for k in ("covered", "total")}
        result["scoped"] = figure.scoped_figure(result)
        figure.validate(result, subject)
        scoped = result["scoped"]
        self.assertEqual(scoped["owner_entry"], 175)
        self.assertEqual(len(scoped["excluded_files"]), 48)  # 40 generated + exactly 8 named
        self.assertEqual(scoped["aggregate"], {"covered": 360, "total": 606})
        self.assertEqual(scoped["file_gaps"][0]["file"],
                         figure.NODE + "/vm/systemSmartContracts/staking_extra.go")
        self.assertEqual(scoped["file_gaps"][0]["uncovered"], 9)
        for group in ("node", "common"):
            for row in scoped[group]["packages"]:
                self.assertTrue(any(f["file"].endswith("near.pb.go.extra.go") for f in row["below_90"]))
        self.assertTrue(any(f["file"] == figure.COMMON + "/staking.go" for f in scoped["file_gaps"]))
        self.assertEqual(figure.decode_summary(figure.encode_summary(result)), result)
        bad = copy.deepcopy(result)
        bad["scoped"]["file_gaps"].reverse()
        with self.assertRaises(ValueError):
            figure.validate(bad, subject)
        bad = copy.deepcopy(result)
        bad["node"]["packages"][0]["files"][0]["total"] += 1
        with self.assertRaises(ValueError):
            figure.scoped_figure(bad)
