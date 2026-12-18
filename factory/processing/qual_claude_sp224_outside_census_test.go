package processing

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-24 24.2 (Part A L4956: "Bind the actual producer, adapter and every
// DRWA consumer"). TestQualF2SP224TimeConsumerInventory reads only
// process/drwa and the drwa-prefixed factory/processing files. DRWA code also
// lives in other packages, and a typed consumer can carry a name without the
// prefix. This census reads every other non-test Go file of the repository,
// whatever its build tags, and classifies:
//
//   - typed: any file naming the typed evaluated-header view or receiving it
//     from the factory hand-over (the producer adapter and every consumer);
//   - executing: any file asking the native importer for the executing block;
//   - historical, stored-epoch, wall-clock and hook-clock reads in every file
//     owned by DRWA (a drwa name, or a typed file).
//
// The sets are exact, so a new DRWA time read outside the core directories
// fails here until it is classified, and every listed file must have a
// disposition, by its repository path, in the maintained inventory.
func TestQualClaudeSP224TimeReadsOutsideCoreCensus(t *testing.T) {
	root := filepath.Join("..", "..")
	found := map[string]map[string]bool{}
	add := func(path, class string) {
		if found[path] == nil {
			found[path] = map[string]bool{}
		}
		found[path][class] = true
	}
	callName := func(expression ast.Expr) (string, string) {
		switch function := expression.(type) {
		case *ast.Ident:
			return "", function.Name
		case *ast.SelectorExpr:
			if receiver, ok := function.X.(*ast.Ident); ok {
				return receiver.Name, function.Sel.Name
			}
			return "", function.Sel.Name
		}
		return "", ""
	}
	parsed := 0
	require.NoError(t, filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			// As in the single-clock guard (DEFECTS 51): another package's test
			// may remove its own non-Go directory during a parallel walk.
			if path != root && errors.Is(err, fs.ErrNotExist) && !strings.HasSuffix(path, ".go") {
				return nil
			}
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); name == ".git" || name == "vendor" || name == "testdata" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		// The core directories belong to TestQualF2SP224TimeConsumerInventory.
		if strings.HasPrefix(relative, "process/drwa/") || strings.HasPrefix(relative, "factory/processing/drwa") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		parsed++
		typed, executing := false, false
		var reads []string
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.Ident:
				switch n.Name {
				case "HeaderTimeContext", "HeaderTimeSource", "HeaderMilliseconds":
					typed = true
				}
			case *ast.CallExpr:
				receiver, name := callName(n.Fun)
				switch name {
				case "drwaHeaderTimeSource", "SetHeaderTimeSource", "ExecutionCoordinates", "EvaluatedHeaderTimeContext":
					typed = true
				case "ExecutingBlock":
					executing = true
				case "GetEpoch", "GetRound", "GetTimestampMs", "GetTimeStamp":
					reads = append(reads, "historical")
				case "GetCurrentEpoch":
					reads = append(reads, "stored-epoch")
				case "Now", "Since", "Until":
					if receiver == "time" {
						reads = append(reads, "wall-clock")
					}
				case "CurrentTimeStamp", "CurrentTimeStampMs", "CurrentRound", "CurrentEpoch", "LastTimeStamp", "LastRound",
					"LastEpoch", "RoundTimeStamp", "GetHeaderTimestamps", "PrepareTimestampBasedOnHeaderData":
					reads = append(reads, "hook-clock")
				}
			}
			return true
		})
		if typed {
			add(relative, "typed")
		}
		if executing {
			add(relative, "executing")
		}
		if typed || strings.Contains(strings.ToLower(filepath.Base(relative)), "drwa") {
			for _, class := range reads {
				add(relative, class)
			}
		}
		return nil
	}))
	require.Greater(t, parsed, 1000, "the whole product tree outside the core census was read")

	actual := map[string]string{}
	for path, classes := range found {
		list := make([]string, 0, len(classes))
		for class := range classes {
			list = append(list, class)
		}
		sort.Strings(list)
		actual[path] = strings.Join(list, ",")
	}
	require.Equal(t, map[string]string{
		// Bootstrap replay storage: retained header round as storage key and
		// epoch in diagnostics; not policy time.
		"epochStart/bootstrap/drwaReplayHistoryStorage.go": "historical",
		// Bootstrap validator-set history walk over epoch-start metablocks and
		// the stored nodes-config epoch; not policy time.
		"epochStart/bootstrap/drwaShardHistory.go": "historical,stored-epoch",
		// OP02 cold reader (build tag drwa_op02_qualification only): receives
		// the factory hand-over and the evaluated context; no other clock.
		"factory/processing/qualOP02ColdRead.go": "typed",
		// D16 qualification receipt socket write deadline; local I/O only.
		"node/drwaD16Receipt_linux.go": "wall-clock",
		// D16 qualification diagnostic sample instant; observation only.
		"node/drwaOriginalStartup.go": "wall-clock",
		// Local startup wait for the original role grant (refuses on expiry)
		// and the D16 observation instant; no consensus or policy decision.
		"node/drwaOriginalStartup_linux.go": "wall-clock",
		// Finality import compares the stored result's header coordinates
		// with the header; historical identity, not policy time.
		"process/block/drwaFinalityImport.go": "historical",
		// Built-in admission activation coordinate of the installed header
		// (entry 11 D-2 open); not policy validity time.
		"process/smartContract/hooks/drwaBuiltInAdmission.go": "historical",
		// The sole producer adapter: the native hook's own millisecond read
		// and its activation coordinate.
		"process/smartContract/hooks/evaluatedHeaderTime.go": "historical,hook-clock,typed",
		// Nodes-coordinator epoch readiness reads the stored registry epoch.
		"sharding/nodesCoordinator/drwaEpochReadiness.go": "stored-epoch",
	}, actual)

	inventory, err := os.ReadFile(filepath.Join(root, "docs", "drwa", "SP2-24_TIME_INVENTORY.md"))
	require.NoError(t, err)
	for path := range actual {
		require.Contains(t, string(inventory), "`"+path+"`", "unclassified time read outside the core census: %s", path)
	}
}
