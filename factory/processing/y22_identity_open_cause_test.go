package processing

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/require"
)

// The open may fail after a successful Lstat; its branch must classify that
// local read fault while retaining the OS cause.
func TestY22IdentityOpenKeepsLocalCause(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "drwaNetworkIdentityStartup.go", nil, 0)
	require.NoError(t, err)
	found, classified := false, false
	ast.Inspect(file, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "readConfiguredDRWAIdentity" {
			return true
		}
		for i, stmt := range fn.Body.List {
			assign, ok := stmt.(*ast.AssignStmt)
			if !ok || len(assign.Rhs) != 1 || i+1 >= len(fn.Body.List) {
				continue
			}
			call, ok := assign.Rhs[0].(*ast.CallExpr)
			if !ok {
				continue
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "Open" {
				continue
			}
			pkg, ok := selector.X.(*ast.Ident)
			if !ok || pkg.Name != "os" {
				continue
			}
			found = true
			branch, ok := fn.Body.List[i+1].(*ast.IfStmt)
			if !ok || len(branch.Body.List) != 1 {
				break
			}
			ret, ok := branch.Body.List[0].(*ast.ReturnStmt)
			if !ok || len(ret.Results) != 2 {
				break
			}
			wrapper, ok := ret.Results[1].(*ast.CallExpr)
			if !ok || len(wrapper.Args) != 1 {
				break
			}
			name, ok := wrapper.Fun.(*ast.Ident)
			if !ok || name.Name != "drwaIdentityReadFault" {
				break
			}
			cause, ok := wrapper.Args[0].(*ast.Ident)
			classified = ok && cause.Name == "err"
			break
		}
		return false
	})
	require.True(t, found, "production identity open branch was not found")
	require.True(t, classified, "os.Open failure must return a node-local fault with its cause")
}
