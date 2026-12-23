package processing

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/require"
)

// The filesystem can change between Lstat, Open, Stat, and ReadAll. Runtime
// probes cover the stable missing-file and malformed-digest cases; this pin
// also covers the race-only read branches without a timing-sensitive test.
func TestQualY17R59StartupIdentityReadBranchesRetainCause(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "drwaNetworkIdentityStartup.go", nil, 0)
	require.NoError(t, err)
	var dropped []int
	ast.Inspect(file, func(node ast.Node) bool {
		branch, ok := node.(*ast.IfStmt)
		if !ok || !y17R59ErrNonNil(branch.Cond) {
			return true
		}
		for _, stmt := range branch.Body.List {
			ret, ok := stmt.(*ast.ReturnStmt)
			if !ok {
				continue
			}
			for _, value := range ret.Results {
				selector, ok := value.(*ast.SelectorExpr)
				if !ok || selector.Sel.Name != "ErrDeploymentIdentity" {
					continue
				}
				owner, ok := selector.X.(*ast.Ident)
				if ok && owner.Name == "drwa" {
					dropped = append(dropped, fset.Position(ret.Pos()).Line)
				}
			}
		}
		return true
	})
	require.Empty(t, dropped, "fallible configured identity read branches return a bare public refusal at these lines")
}

func y17R59ErrNonNil(node ast.Node) bool {
	found := false
	ast.Inspect(node, func(current ast.Node) bool {
		comparison, ok := current.(*ast.BinaryExpr)
		if !ok || comparison.Op != token.NEQ {
			return true
		}
		left, leftOK := comparison.X.(*ast.Ident)
		right, rightOK := comparison.Y.(*ast.Ident)
		if leftOK && rightOK && ((left.Name == "err" && right.Name == "nil") || (left.Name == "nil" && right.Name == "err")) {
			found = true
		}
		return true
	})
	return found
}
