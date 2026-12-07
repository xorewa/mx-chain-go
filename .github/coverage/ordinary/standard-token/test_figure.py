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
