package drwa

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Invariant I1, two-tier pin (ERROR_CLASS_RULES r2 §1.6; lane I2). No value
// use of vm.ErrDRWAExecution outside errors.Is/As, an ==/!= comparison or a
// switch case, in non-test Go files:
//   - tier 1, DRWA-owned files (process/drwa/..., any file named drwa*):
//     none, except the marker's own definitions (vm/drwaExecution.go) and
//     the creators (vm/drwaErrorClass.go). Every node-local or pending
//     cause is made by a vm creator of its BLAST_RADIUS class
//     (evidence i2/BLAST_RADIUS_PRODUCERS.tsv);
//   - tier 2, upstream-origin files with DRWA branches: exactly the listed
//     sites, by file and function, each with its BLAST_RADIUS row.
//
// A new direct construction anywhere fails the pin.
func TestQualLaneI2DirectProducerTwoTierPin(t *testing.T) {
	got := laneI2DirectProducers(t, filepath.Join("..", ".."))
	tier1 := map[string]int{}
	tier2 := map[string]int{}
	for key, n := range got {
		file := strings.SplitN(key, ":", 2)[0]
		if laneI2Tier1(file) {
			tier1[key] = n
		} else {
			tier2[key] = n
		}
	}
	require.Equal(t, map[string]int{
		"vm/drwaErrorClass.go:DRWAStoreFault":       1,
		"vm/drwaErrorClass.go:DRWALocalRecordFault": 1,
		"vm/drwaErrorClass.go:DRWAContextChanged":   2,
		"vm/drwaErrorClass.go:DRWAConfigFault":      1,
		"vm/drwaErrorClass.go:DRWAMarkNodeLocal":    1,
		"vm/drwaExecution.go:":                      2,
	}, tier1, "tier 1: only the marker definitions and the vm creators")
	require.Equal(t, laneI2Tier2Producers, tier2, "tier 2: exactly the listed upstream-origin sites")
}

func laneI2Tier1(file string) bool {
	base := filepath.Base(file)
	return strings.HasPrefix(file, "process/drwa/") || strings.HasPrefix(base, "drwa") || strings.HasPrefix(base, "DRWA")
}

// laneI2DirectProducers counts the value uses of vm.ErrDRWAExecution (and of
// ErrDRWAExecution inside package vm) per file:function.
func laneI2DirectProducers(t *testing.T, root string) map[string]int {
	t.Helper()
	out := map[string]int{}
	fset := token.NewFileSet()
	require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path != root && (name == "vendor" || name == "integrationTests" || name == "testscommon" || strings.HasPrefix(name, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		require.NoError(t, err)
		rel = filepath.ToSlash(rel)
		var stack []ast.Node
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return false
			}
			stack = append(stack, n)
			match := false
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && id.Name == "vm" && x.Sel.Name == "ErrDRWAExecution" {
					match = true
				}
			case *ast.Ident:
				if x.Name == "ErrDRWAExecution" && file.Name.Name == "vm" {
					if _, sel := stack[len(stack)-2].(*ast.SelectorExpr); !sel {
						match = true
					}
				}
			}
			if !match {
				return true
			}
			fn := ""
			for i := len(stack) - 2; i >= 0; i-- {
				switch s := stack[i].(type) {
				case *ast.CallExpr:
					if se, ok := s.Fun.(*ast.SelectorExpr); ok {
						if id, ok := se.X.(*ast.Ident); ok && id.Name == "errors" && (se.Sel.Name == "Is" || se.Sel.Name == "As") {
							return true
						}
					}
				case *ast.BinaryExpr:
					if s.Op == token.EQL || s.Op == token.NEQ {
						return true
					}
				case *ast.CaseClause:
					for _, x := range s.List {
						if ast.Node(x) == stack[i+1] {
							return true
						}
					}
				case *ast.FuncDecl:
					fn = s.Name.Name
					if s.Recv != nil && len(s.Recv.List) > 0 {
						var b strings.Builder
						require.NoError(t, printer.Fprint(&b, fset, s.Recv.List[0].Type))
						fn = b.String() + "." + fn
					}
					i = -1
				}
			}
			out[rel+":"+fn]++
			return true
		})
		return nil
	}))
	return out
}
