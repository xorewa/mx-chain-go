package drwa

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The open's two state sources read the seal's phase record and take a
// credited shard as a shard whose attested state passed the metachain's
// rules. That holds only while every way of crediting a shard in a phase
// passes the phase's check, and every setup phase is installed with one. A
// shard's entry is one hash: nothing at the open can tell an entry written
// without the check from one written with it. So the writers are a closed
// set, enumerated here from the product's source; a new one fails this test
// and has to be judged against that invariant before it is added.
func TestQualSP238SWritersOfAPhaseEntryAreAClosedSet(t *testing.T) {
	// The function that credits, the two forms without a family check (used
	// by no product code) and the installation of a phase with its check.
	// Also watched: who asks a setup source for the seal state item. The
	// setup owner's read leans on what the seal owner verified in the same
	// call before asking (membership, the CEB's dependency set); that is a
	// property of the code only while the seal's application is the one caller.
	watched := map[string]bool{"prepareAcknowledgement": true, "acknowledge": true, "acknowledgeOwned": true, "SetPhase": true,
		"SealStateItem": true}
	var found []string
	root := filepath.Join("..", "..")
	files := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			name := entry.Name()
			if path != root && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		parsed, parseErr := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
		if parseErr != nil {
			return parseErr
		}
		relative, _ := filepath.Rel(root, path)
		for _, declaration := range parsed.Decls {
			function, isFunction := declaration.(*ast.FuncDecl)
			if !isFunction || function.Body == nil {
				continue
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				call, isCall := node.(*ast.CallExpr)
				if !isCall {
					return true
				}
				selector, isSelector := call.Fun.(*ast.SelectorExpr)
				if isSelector && watched[selector.Sel.Name] {
					found = append(found, filepath.ToSlash(relative)+" "+function.Name.Name+" calls "+selector.Sel.Name)
				}
				return true
			})
		}
		return nil
	})
	require.NoError(t, err)
	sort.Strings(found)
	require.Equal(t, []string{
		// The bootstrap phase has its check. The second call installs only
		// native family sources selected by NativePhaseSource, whose retained
		// transition is verified before any shard is credited. The setup
		// family's three phases each have the check Phase returns.
		"factory/processing/drwaPhaseDrivers.go installDRWAPhaseDrivers calls SetPhase",
		"factory/processing/drwaPhaseDrivers.go installDRWAPhaseDrivers calls SetPhase",
		"factory/processing/drwaSetup.go installDRWASetupOperations calls SetPhase",
		// The two forms of the records owner that credit without a family's
		// check have no caller outside these definitions.
		"process/drwa/convergenceRecords.go acknowledge calls prepareAcknowledgement",
		"process/drwa/convergenceRecords.go acknowledgeOwned calls prepareAcknowledgement",
		// The seal's application: the one caller of the setup source's item.
		"process/drwa/lifecycleSeal.go Apply calls SealStateItem",
		// The presenter: the one product path that credits a shard.
		"process/drwa/phaseAcknowledgements.go Acknowledge calls prepareAcknowledgement",
	}, found)

	// And the setup family gives every one of its phases a check.
	o := &SetupOrigin{}
	for _, phase := range SetupPhaseNames() {
		source, check, phaseErr := o.Phase(phase)
		require.NoError(t, phaseErr, phase)
		require.NotNil(t, source, phase)
		require.NotNil(t, check, phase)
	}
}
