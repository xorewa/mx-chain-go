package processing

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Lane J pins of the extending checkpoint's premises.
//
// (1) Only the INITIAL plane's own root check is checkpointed: the
// checkpointed source methods are called in non-test code only from
// verifyNativeInitialSelectedState with its verify closure, and every
// checkpoint label reaches the cursor only from the three INITIAL methods.
// A callback that must observe every root (scoped re-admission) keeps the
// unlabelled method.
func TestQualClaudeJCheckpointedCallersPinned(t *testing.T) {
	type site struct{ file, fn, call, arg string }
	collect := func(dir string, calls map[string]bool) []site {
		var out []site
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
			require.NoError(t, err)
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || !calls[sel.Sel.Name] {
						return true
					}
					arg := ""
					if len(call.Args) != 0 {
						last := call.Args[len(call.Args)-1]
						if id, ok := last.(*ast.Ident); ok {
							arg = id.Name
						} else if s, ok := last.(*ast.SelectorExpr); ok {
							arg = s.Sel.Name
						} else {
							arg = "<expr>"
						}
					}
					out = append(out, site{name, fn.Name.Name, sel.Sel.Name, arg})
					return true
				})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].file+out[i].fn+out[i].call < out[j].file+out[j].fn+out[j].call })
		return out
	}
	process := collect(filepath.Join("..", "..", "process", "drwa"),
		map[string]bool{"VerifyNativeInitialPlaneSelectedState": true, "VerifyNativeInitialOwnShardApplicability": true})
	require.Equal(t, []site{
		{"nativeInitialPlane.go", "verifyNativeInitialSelectedState", "VerifyNativeInitialOwnShardApplicability", "verify"},
		{"nativeInitialPlane.go", "verifyNativeInitialSelectedState", "VerifyNativeInitialPlaneSelectedState", "verify"},
	}, process)
	factory := collect(".", map[string]bool{"meteredInitialNativeHistory": true, "resumeInitialNativeHistory": true})
	require.Equal(t, []site{
		{"drwaInitialHistoryCursor.go", "meteredInitialNativeHistory", "resumeInitialNativeHistory", "label"},
		{"drwaNativeAcceptedHistory.go", "VerifyNativeInitialOwnShardApplicability", "meteredInitialNativeHistory", "semantics"},
		{"drwaNativeAcceptedHistory.go", "VerifyNativeInitialPlaneSelectedState", "meteredInitialNativeHistory", "initialCheckpointStateSemantics"},
		{"drwaNativeAcceptedHistory.go", "VerifyNativeInitialSelectedState", "meteredInitialNativeHistory", "nil"},
		{"drwaNativeAcceptedHistory.go", "verifySelectedNativeHistoryFullDepth", "meteredInitialNativeHistory", "initialCheckpointCanonicalSemantics"},
	}, factory)
}
