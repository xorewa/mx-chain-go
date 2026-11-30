package drwa

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Claude A's condition (1) on the scope-appointment row's adopted evidence
// (owner decision 114 item 3 part 2): only the enrolment's reader can give a
// view the adopted verification. The field is unexported, on an unexported
// type, in this package - no other package and no node configuration can
// reach it - and within this package exactly one product site sets it: the
// enrolment reader's view (registrationEnrolmentIngress.go). Every product
// .go file of the package is parsed; a field key or an assignment naming
// adoptedPossession anywhere else fails this test.
func TestQualSP238OnlyTheEnrolmentReaderSetsTheAdoptedPossession(t *testing.T) {
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	files := token.NewFileSet()
	var sites []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, parseErr := parser.ParseFile(files, filepath.Join(".", name), nil, 0)
		require.NoError(t, parseErr, name)
		ast.Inspect(parsed, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.KeyValueExpr:
				if key, ok := n.Key.(*ast.Ident); ok && key.Name == "adoptedPossession" {
					sites = append(sites, name+": field key")
				}
			case *ast.AssignStmt:
				for _, left := range n.Lhs {
					if selector, ok := left.(*ast.SelectorExpr); ok && selector.Sel.Name == "adoptedPossession" {
						sites = append(sites, name+": assignment")
					}
				}
			}
			return true
		})
	}
	require.Equal(t, []string{"registrationEnrolmentIngress.go: field key"}, sites)
}
