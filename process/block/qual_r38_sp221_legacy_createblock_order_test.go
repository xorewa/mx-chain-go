package block

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/require"
)

// Pin the native entry ordering without inducing a concurrent failure in a
// live processor or altering the upstream process-status implementation.
func TestQualR38SP221LegacyMetaCreateBlockOwnedCheckOrder(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "metablock.go", nil, 0)
	require.NoError(t, err)
	var body []ast.Stmt
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if ok && fn.Name.Name == "CreateBlock" && fn.Recv != nil {
			body = fn.Body.List
			break
		}
	}
	require.NotEmpty(t, body, "native legacy CreateBlock declaration")
	for i, statement := range body {
		acquired, ok := statement.(*ast.IfStmt)
		if !ok {
			continue
		}
		condition, ok := acquired.Cond.(*ast.UnaryExpr)
		if !ok || condition.Op != token.NOT {
			continue
		}
		call, ok := condition.X.(*ast.CallExpr)
		if !ok {
			continue
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != "TrySetBusy" {
			continue
		}
		require.Greater(t, len(body), i+2)
		release, ok := body[i+1].(*ast.DeferStmt)
		require.True(t, ok, "native lease must have deferred release")
		releaseMethod, ok := release.Call.Fun.(*ast.SelectorExpr)
		require.True(t, ok)
		require.Equal(t, "SetIdle", releaseMethod.Sel.Name)
		owned, ok := body[i+2].(*ast.IfStmt)
		require.True(t, ok, "owned DRWA readiness recheck must precede initialization")
		assign, ok := owned.Init.(*ast.AssignStmt)
		require.True(t, ok)
		require.Len(t, assign.Rhs, 1)
		check, ok := assign.Rhs[0].(*ast.CallExpr)
		require.True(t, ok)
		method, ok := check.Fun.(*ast.SelectorExpr)
		require.True(t, ok)
		require.Equal(t, "drwaOwnedExecutionError", method.Sel.Name)
		require.Len(t, owned.Body.List, 1)
		returned, ok := owned.Body.List[0].(*ast.ReturnStmt)
		require.True(t, ok)
		require.Len(t, returned.Results, 3)
		last, ok := returned.Results[2].(*ast.Ident)
		require.True(t, ok)
		require.Equal(t, "err", last.Name)
		return
	}
	t.Fatal("native lease acquisition was not found")
}
