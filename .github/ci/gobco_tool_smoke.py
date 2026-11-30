"""Offline synthetic CI-only checks for the gobco tool overlay, no product imports."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

FIXTURES = {
    "go.mod": "module example.test/coverage\n\ngo 1.26\n",
    "helper/display.go": """package helper
func Display(n int) string {
    if n > 0 { return "positive" }
    return "other"
}
""",
    "helper/export_test.go": """package helper
func ExportLabel(n int) string { return Display(n) }
""",
    "helper/display_test.go": """package helper_test
import ("testing"; "example.test/coverage/helper")
func TestDisplay(t *testing.T) {
    if helper.ExportLabel(9) != "positive" || helper.ExportLabel(0) != "other" {
        t.Fatal("unexpected ordinary label")
    }
}
""",
    "tagged/value.go": """package tagged
func Display(n int) string {
    if n > 0 { return "positive" }
    return "other"
}
""",
    "tagged/selection_default.go": """//go:build !gobcoextra
package tagged
const selection = "default"
""",
    "tagged/selection_other.go": """//go:build gobcoextra
package tagged
const selection = "extra"
""",
    "tagged/value_test.go": """package tagged
import "testing"
func TestDisplay(t *testing.T) {
    if selection == "" || Display(1) != "positive" || Display(0) != "other" {
        t.Fatal("unexpected ordinary label")
    }
}
""",
    "tagged/selection_extra_test.go": """//go:build gobcoextra
package tagged
import "testing"
func TestSelectedTag(t *testing.T) {
    if selection != "extra" { t.Fatal("wrong build-selected value") }
}
""",
    "unrelated/label.go": "package label\nconst Value = \"ordinary\"\n",
    "bridge/display.go": """package label
func Display(n int) string {
    if n > 0 { return "positive" }
    return "other"
}
""",
    "bridge/display_test.go": """package label_test
import ("testing"; label "example.test/coverage/unrelated"; target "example.test/coverage/bridge")
func TestDisplay(t *testing.T) {
    if label.Value != "ordinary" || target.Display(1) != "positive" || target.Display(0) != "other" {
        t.Fatal("unexpected label")
    }
}
""",
    "noself/display.go": """package noself
func Display(n int) string {
    if n > 0 { return "positive" }
    return "other"
}
""",
    "noself/display_test.go": """package noself_test
import ("os"; "testing")
func TestMain(m *testing.M) { os.Exit(m.Run()) }
func TestDetached(t *testing.T) {
    if len("abc") != 3 { t.Fatal("unexpected ordinary value") }
}
""",
    "sourceview/display.go": """package sourceview
func Display(n int) string {
    if n > 0 { return "positive" }
    return "other"
}
""",
    "sourceview/display_test.go": """package sourceview
import ("os"; "strings"; "testing")
func TestSourceAndExecution(t *testing.T) {
    if Display(1) != "positive" || Display(0) != "other" { t.Fatal("unexpected label") }
    data, err := os.ReadFile("display.go")
    if err != nil { t.Fatal(err) }
    expected := `package sourceview
func Display(n int) string {
    if n > 0 { return "positive" }
    return "other"
}
`
    if string(data) != expected { t.Fatal("ordinary source bytes changed") }
    entries, err := os.ReadDir(".")
    if err != nil { t.Fatal(err) }
    for _, entry := range entries {
        if strings.HasPrefix(entry.Name(), "gobco_") { t.Fatal("generated compiler input appeared in runtime directory") }
    }
}
""",
    "badtest/display.go": """package badtest
func Display(n int) string {
    if n > 0 { return "positive" }
    return "other"
}
""",
    "badtest/display_test.go": """package badtest
import "testing"
func TestDisplay(t *testing.T) {
    if Display(1) != "deliberately different" { t.Fatal("synthetic expected test failure") }
}
""",
    "badcompile/display.go": """package badcompile
func Display(n int) string {
    if n > 0 { return "positive" }
    return "other"
}
""",
    "badcompile/display_test.go": """package badcompile
import "testing"
func TestDisplay(t *testing.T) {
    _ = missingSyntheticLabel
}
""",
}

def run(binary, baseline=False):
    # These are tool unit fixtures; actual product packages are not used.
    with tempfile.TemporaryDirectory(prefix="gobco-tool-smoke-") as directory, \
         tempfile.TemporaryDirectory(prefix="gobco-tool-scratch-") as scratch:
        root=Path(directory)
        for name, text in FIXTURES.items():
            path=root/name
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text(text)
        cases=[
            ("helper", "", 2, 2, ["TestDisplay"]),
            ("tagged", "", 2, 2, ["TestDisplay"]),
            ("tagged", "-tags=gobcoextra", 2, 2, ["TestDisplay", "TestSelectedTag"]),
            ("bridge", "", 2, 2, ["TestDisplay"]),
            ("noself", "", 0, 2, ["TestDetached"]),
            ("sourceview", "", 2, 2, ["TestSourceAndExecution"]),
            ("badtest", "", None, None, []),
            ("badcompile", "", None, None, []),
        ]
        for pkg, tags, covered, total, tests in cases:
            counts=root/"counts.json"
            counts.unlink(missing_ok=True)
            env=dict(os.environ,TMPDIR=str(scratch),GOTOOLCHAIN="local",GOENV="off",GOWORK="off",
                     GOPROXY="off",GOSUMDB="off",GOVCS="*:off",GOTELEMETRY="off",
                     GOFLAGS=("-mod=readonly "+tags).strip())
            proc=subprocess.run([str(binary),"-branch","-list-all","-stats",str(counts),
                                 "-test=-json","./"+pkg],cwd=root,env=env,capture_output=True,text=True)
            match=re.search(r"^Branch coverage: (\d+)/(\d+)$",proc.stdout,re.M)
            profile=tuple(map(int,match.groups())) if match else None
            events=[]
            for line in proc.stdout.splitlines():
                try: event=json.loads(line)
                except ValueError: continue
                if isinstance(event,dict): events.append(event)
            passed=sorted(x["Test"] for x in events if x.get("Action")=="pass" and x.get("Test"))
            if not baseline:
                if covered is not None:
                    assert proc.returncode==0 and profile==(covered,total) and passed==sorted(tests) and counts.is_file(), (pkg,tags,proc.returncode,profile,passed,proc.stdout[-350:],proc.stderr[:300])
                else:
                    assert proc.returncode!=0, (pkg,tags,proc.returncode)
                    if pkg == "badtest":
                        assert any(x.get("Action")=="fail" and x.get("Test")=="TestDisplay" for x in events)
                    else:
                        assert any(x.get("Action")=="output" and "[build failed]" in x.get("Output","") for x in events)
            print(json.dumps(dict(package=pkg,flags=tags,exit=proc.returncode,
                      branches=profile,passed=passed, named_failures=[x["Test"] for x in events if x.get("Action")=="fail" and x.get("Test")],
                      build_failure=any(x.get("Action")=="output" and "[build failed]" in x.get("Output","") for x in events),stats_present=counts.is_file())))
            # The whole trial is intentionally rooted in a temporary module and every
            # source file stays unchanged, including excluded build-tag source.
            assert all((root/name).read_text()==value for name,value in FIXTURES.items())

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary",type=Path,required=True)
    parser.add_argument("--baseline-observe",action="store_true")
    args=parser.parse_args()
    run(args.binary.resolve(),args.baseline_observe)
