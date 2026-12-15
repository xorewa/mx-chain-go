package processing

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestQualX71SP223InstalledFamilyOwnerCensus is the source-side counterpart
// of the existing production-host tests. It records the complete installed
// receiving boundary on this candidate. Native record owners are installed
// for the remaining families; absent native producers still refuse a phase.
func TestQualX71SP223InstalledFamilyOwnerCensus(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	files := token.NewFileSet()
	var installed []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		require.NoError(t, walkErr)
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		relative, relErr := filepath.Rel(root, path)
		require.NoError(t, relErr)
		parsed, parseErr := parser.ParseFile(files, path, nil, 0)
		require.NoError(t, parseErr)
		for _, declaration := range parsed.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || selector.Sel.Name != "SetFamilyOwner" {
					return true
				}
				require.Len(t, call.Args, 2, "%s/%s", relative, function.Name.Name)
				var family bytes.Buffer
				require.NoError(t, printer.Fprint(&family, files, call.Args[0]))
				installed = append(installed, filepath.ToSlash(relative)+"/"+function.Name.Name+"/"+family.String())
				return true
			})
		}
		return nil
	})
	require.NoError(t, err)

	sort.Strings(installed)
	require.Equal(t, []string{
		"factory/processing/drwaLifecycleSeal.go/installDRWABootstrapReadinessOrigin/drwa.ConvergenceFamilyBootstrap",
		"factory/processing/drwaLifecycleSeal.go/installDRWALifecycleSealOrigin/drwa.ConvergenceFamilyCEB",
		"factory/processing/drwaLifecycleSeal.go/installDRWALifecycleSealOrigin/drwa.ConvergenceFamilyContinuation",
		"factory/processing/drwaLifecycleSeal.go/installDRWALifecycleSealOrigin/drwa.ConvergenceFamilyRebindFence",
		"factory/processing/drwaLifecycleSeal.go/installDRWALifecycleSealOrigin/drwa.ConvergenceFamilyRecoveryCEB",
		"factory/processing/drwaLifecycleSeal.go/installDRWALifecycleSealOrigin/drwa.ConvergenceFamilyRetirement",
		"factory/processing/drwaLifecycleSeal.go/installDRWALifecycleSealOrigin/drwa.ConvergenceFamilyRoot",
		"factory/processing/drwaLifecycleSeal.go/installDRWALifecycleSealOrigin/drwa.ConvergenceFamilySetup",
	}, installed)
}
