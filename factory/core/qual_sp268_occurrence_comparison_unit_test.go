package core

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/require"
)

// This deliberately neutral source contains no product call or dispatch.
func qualSP268FixtureCalls(t *testing.T, source string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", source, 0)
	require.NoError(t, err)
	var calls []string
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if ok {
				name, plain := call.Fun.(*ast.Ident)
				if plain && name.Name == "paint" {
					calls = append(calls, "fixture.go:"+fn.Name.Name+":"+name.Name)
				}
			}
			return true
		})
	}
	return calls
}

func TestQualSP268OccurrenceComparisonNeutralFixture(t *testing.T) {
	const source = "package fixture; func decorate(){paint()}"
	const duplicate = "package fixture; func decorate(){paint();paint()}"
	const empty = "package fixture; func decorate(){}"
	const key = "fixture.go:decorate:paint"
	rows := []qualSP268Row{{Layer: "fixture", Key: key}}
	require.NoError(t, qualSP268Compare("fixture", qualSP268FixtureCalls(t, source), rows))
	require.ErrorContains(t, qualSP268Compare("fixture", qualSP268FixtureCalls(t, duplicate), rows), "occurrence count mismatch")
	require.ErrorContains(t, qualSP268Compare("fixture", qualSP268FixtureCalls(t, empty), rows), "no longer generated")

	pins := map[string]int{key: 2}
	require.NoError(t, qualSP268CompareOccurrences("fixture", qualSP268FixtureCalls(t, duplicate), rows, pins))
	require.ErrorContains(t, qualSP268CompareOccurrences("fixture", qualSP268FixtureCalls(t, source), rows, pins), "occurrence count mismatch")
	require.ErrorContains(t, qualSP268CompareOccurrences("fixture", qualSP268FixtureCalls(t, source), rows, map[string]int{key: 0}), "invalid occurrence count")
	require.ErrorContains(t, qualSP268CompareOccurrences("fixture", qualSP268FixtureCalls(t, source), rows, map[string]int{"fixture.go:other:paint": 1}), "occurrence pin without classification")
	require.ErrorContains(t, qualSP268Compare("fixture", qualSP268FixtureCalls(t, source), append(rows, rows[0])), "duplicate classification")
}
