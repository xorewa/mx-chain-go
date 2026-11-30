package drwa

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

// The equivalence of the set-aside mutants M50 and M50b on the corrected
// account reader rests on one property of the code: the projection whose
// carrying header the origin references reader counts in is the one object
// readBoundedContext built from the headers it decoded and authenticated. That
// holds only while the projection has that one construction site and no code
// assigns its header fields afterwards. Both are enumerated here from the
// product source of the package, by the parser; a new construction, a new
// assignment, a new(…) or a declared value of the type fails this test and
// has to be judged against that property before it is added.
func TestQualSP280SProjectionHasOneConstructionSite(t *testing.T) {
	files := token.NewFileSet()
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	var constructions, assignments, others []string
	fields := map[string]bool{"carryingHash": true, "carryingHeader": true, "consumerHeader": true, "executedHeader": true, "meta": true, "metaHeaderHashes": true}
	isProjection := func(e ast.Expr) bool {
		ident, ok := e.(*ast.Ident)
		return ok && ident.Name == "canonicalResultProjection"
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, parseErr := parser.ParseFile(files, filepath.Join(".", name), nil, parser.SkipObjectResolution)
		require.NoError(t, parseErr)
		for _, declaration := range parsed.Decls {
			function, isFunction := declaration.(*ast.FuncDecl)
			if !isFunction || function.Body == nil {
				continue
			}
			where := name + " " + function.Name.Name
			ast.Inspect(function.Body, func(node ast.Node) bool {
				switch n := node.(type) {
				case *ast.CompositeLit:
					if isProjection(n.Type) {
						constructions = append(constructions, where)
					}
				case *ast.CallExpr:
					if fun, ok := n.Fun.(*ast.Ident); ok && fun.Name == "new" && len(n.Args) == 1 && isProjection(n.Args[0]) {
						others = append(others, where+" new")
					}
				case *ast.ValueSpec:
					if n.Type != nil && (isProjection(n.Type) || func() bool { s, ok := n.Type.(*ast.StarExpr); return ok && isProjection(s.X) }()) {
						others = append(others, where+" var")
					}
				case *ast.AssignStmt:
					for _, lhs := range n.Lhs {
						if selector, ok := lhs.(*ast.SelectorExpr); ok && fields[selector.Sel.Name] {
							assignments = append(assignments, where+" assigns "+selector.Sel.Name)
						}
					}
				}
				return true
			})
		}
	}
	sort.Strings(constructions)
	sort.Strings(assignments)
	require.Equal(t, []string{"canonicalResult.go readBoundedContext"}, constructions, "the one construction site of the projection")
	// A field of the same name on another type would also be listed here; it
	// has to be shown not to be the projection's before it is admitted.
	require.Empty(t, assignments, "no code assigns a projection field after its construction")
	require.Empty(t, others, "no other way to make a projection value")
}
