package drwa

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"path/filepath"
	"sort"

	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Invariant I2, rule F (ERROR_CLASS_RULES r1 §1.2 and §1.5; review: "store
// call" is an explicit list of callee selectors). In the reader files, no
// `if` condition may join the error of a store call with `||` and return a
// content sentinel: the store error would be flattened into a public
// refusal. The store calls are exactly laneI2StoreCalls. A flattening site
// must propagate the class (keepNodeLocalFault, vm.DRWAKeepClass, a vm
// creator, or the error itself). The pin lists every remaining site; a new
// one fails it.
var laneI2StoreCalls = map[string]bool{
	// StorageService / Storer
	"GetStorer": true, "Get": true, "GetFromEpoch": true, "SearchFirst": true, "Has": true,
	// tries and accounts
	"GetTrie": true, "RetrieveValue": true, "Recreate": true, "RootHash": true,
	"GetExistingAccount": true, "LoadAccount": true, "GetAccountFromBytes": true,
	// retained history, cursor and spill stores
	"RetainedMetaHeader": true, "readCanonicalStoredHeader": true, "readStoredHeader": true,
	"loadShardHistoryCursor": true, "readShardPending": true, "readCursor": true, "readSpill": true,
}

var laneI2RuleFFiles = []string{
	"../../factory/processing/drwa*History*.go",
	"../../factory/processing/drwaHolderOriginalHistory.go",
	"../../factory/processing/drwaSelectedMeta*.go",
	"nativeInitial*.go",
	"holder*.go",
}

func TestQualLaneI2RuleFNoStoreErrorFlattening(t *testing.T) {
	got := laneI2RuleFSites(t)
	require.Equal(t, laneI2RuleFAllowed, got,
		"a store call's error joined with || into a content sentinel (rule F): classify it with keepNodeLocalFault first")
}

// laneI2RuleFAllowed lists the flattening sites left at this commit, all
// No site is OPEN. Closed by lane I item 3:
//   - sub-lane A: the 17 selected-meta replay sites
//     (drwaSelectedMeta{Replay,Resume,Context}.go) are split by cause at
//     source and the plane propagates their class (keepNodeLocalFault);
//     nativeHistoryNodeLocal is retired;
//   - sub-lane B: the carried spill (nativeInitialCarriedSpill.go,
//     nativeInitialShardHistory.go, drwaNativeAcceptedHistory.go) and the
//     finalized anchor (drwaRegistrationAckFinalizedHistory.go) classify
//     their store faults at source; holderNativePriorState.go capture gives
//     its one store read its own error variable (the matched err was
//     core.CalculateHash, never joined with a store error).
var laneI2RuleFAllowed = []string{}

func laneI2RuleFSites(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	var files []string
	for _, pattern := range laneI2RuleFFiles {
		matches, err := filepath.Glob(pattern)
		require.NoError(t, err)
		for _, m := range matches {
			if !strings.HasSuffix(m, "_test.go") {
				files = append(files, m)
			}
		}
	}
	require.NotEmpty(t, files)
	out := []string{}
	for _, path := range files {
		file, err := parser.ParseFile(fset, path, nil, 0)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			// The store-call error variables of this function.
			storeVars := map[string]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				a, ok := n.(*ast.AssignStmt)
				if !ok || len(a.Rhs) != 1 {
					return true
				}
				call, ok := a.Rhs[0].(*ast.CallExpr)
				if !ok || !laneI2StoreCalls[laneI2CalleeName(call)] {
					return true
				}
				if id, ok := a.Lhs[len(a.Lhs)-1].(*ast.Ident); ok && id.Name != "_" {
					storeVars[id.Name] = true
				}
				return true
			})
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				stmt, ok := n.(*ast.IfStmt)
				if !ok {
					return true
				}
				cond, ok := stmt.Cond.(*ast.BinaryExpr)
				if !ok || cond.Op != token.LOR {
					return true
				}
				variable := laneI2StoreErrOperand(cond, storeVars)
				if variable == "" || len(stmt.Body.List) == 0 {
					return true
				}
				ret, ok := stmt.Body.List[len(stmt.Body.List)-1].(*ast.ReturnStmt)
				if !ok || len(ret.Results) == 0 {
					return true
				}
				last := ret.Results[len(ret.Results)-1]
				var b strings.Builder
				require.NoError(t, printer.Fprint(&b, fset, last))
				text := b.String()
				if text == variable || strings.Contains(text, "keepNodeLocalFault(") || strings.Contains(text, "DRWAKeepClass(") ||
					strings.Contains(text, "vm.DRWA") || strings.Contains(text, "("+variable+")") {
					return true
				}
				pos := fset.Position(stmt.Pos())
				out = append(out, filepath.Base(path)+":"+fn.Name.Name+":"+variable+" -> "+text)
				_ = pos
				return true
			})
		}
	}
	sort.Strings(out)
	return out
}

func laneI2CalleeName(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.SelectorExpr:
		return f.Sel.Name
	case *ast.Ident:
		return f.Name
	}
	return ""
}

// laneI2StoreErrOperand returns the store-error variable joined with || in
// cond (as `v != nil`), or "".
func laneI2StoreErrOperand(cond ast.Expr, storeVars map[string]bool) string {
	switch c := cond.(type) {
	case *ast.ParenExpr:
		return laneI2StoreErrOperand(c.X, storeVars)
	case *ast.BinaryExpr:
		if c.Op == token.LOR {
			if v := laneI2StoreErrOperand(c.X, storeVars); v != "" {
				return v
			}
			return laneI2StoreErrOperand(c.Y, storeVars)
		}
		if c.Op == token.NEQ {
			if id, ok := c.X.(*ast.Ident); ok && storeVars[id.Name] {
				if nilIdent, ok := c.Y.(*ast.Ident); ok && nilIdent.Name == "nil" {
					return id.Name
				}
			}
		}
	}
	return ""
}
