package processing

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

// F-1 sweep pin, per function (FINAL_REVIEW N-3): the per-role
// native-history budget (readBytes / nativeReadBytes / NativeRecordBytes,
// from NativeHistory.Bytes) may bound only these functions, each a node-local
// read whose failure no transaction outcome can observe as a public refusal:
//   - nativeReadBytes itself (the definition) and the factory wiring;
//   - the persisted registry history and window snapshot (registry readiness,
//     joined with vm.ErrDRWAExecution) and the registration ACK finalized path;
//   - resumeSelectedMetaPredecessor, the selected-meta replay step: a read
//     over this per-node budget is DRWAConfigFault at its source (lane I
//     item 3), and its transaction-path entry (process/drwa
//     verifyNativeInitialPlane) propagates that node-local class
//     (TestQualClaudeN2SelectedHistoryFailureIsNodeLocalOnThePlane,
//     and laneISelectedMetaReplayClasses in TestC2JCanonicalInitialPredecessor).
//
// A new use anywhere else, or another use inside an allowed file, fails.
func TestQualClaudeF1NativeReadBytesOnlyOnNodeLocalPaths(t *testing.T) {
	allowed := map[string]int{
		"drwaNativeAcceptedHistory.go:nativeAcceptedHistory.nativeReadBytes":                        2, // definition
		"drwaFinalityImport.go:processComponentsFactory.newDRWAFinalityImport":                      1, // wiring
		"drwaPersistedAcceptedHistory.go:drwaFinalityEvidence.verifyPersistedRegistryHistory":       3,
		"drwaRegistrationAckFinalizedHistory.go:drwaFinalityEvidence.readRegistrationFinalizedPath": 1,
		"drwaRegistryOriginRetention.go:drwaFinalityEvidence.persistedRegistryWindowSnapshot":       1,
		"drwaSelectedMetaResume.go:drwaFinalityEvidence.resumeSelectedMetaPredecessor":              1,
	}
	used := claudeF1FunctionUses(t, "nativeReadBytes", "readBytes", "NativeRecordBytes")
	require.Equal(t, allowed, used, "native read budget used outside the node-local functions")
}

// claudeF1FunctionUses counts, per "file:Receiver.Function", the uses of the
// given selectors in this package's production files.
func claudeF1FunctionUses(t *testing.T, selectors ...string) map[string]int {
	t.Helper()
	wanted := map[string]bool{}
	for _, name := range selectors {
		wanted[name] = true
	}
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	uses := map[string]int{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		require.NoError(t, err)
		f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		require.NoError(t, err)
		ast.Inspect(f, func(n ast.Node) bool {
			if _, isFunc := n.(*ast.FuncDecl); !isFunc && n != f {
				return true
			}
			if n == f {
				// package-level declarations other than functions
				for _, decl := range f.Decls {
					if _, isFunc := decl.(*ast.FuncDecl); isFunc {
						continue
					}
					ast.Inspect(decl, func(m ast.Node) bool {
						if sel, ok := m.(*ast.SelectorExpr); ok && wanted[sel.Sel.Name] {
							uses[name+":<package>"]++
						}
						return true
					})
				}
				return true
			}
			fd := n.(*ast.FuncDecl)
			key := name + ":" + claudeF1FunctionName(fd)
			ast.Inspect(fd, func(m ast.Node) bool {
				if sel, ok := m.(*ast.SelectorExpr); ok && wanted[sel.Sel.Name] {
					uses[key]++
				}
				return true
			})
			return false
		})
	}
	return uses
}

func claudeF1FunctionName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) != 1 {
		return fd.Name.Name
	}
	recv := fd.Recv.List[0].Type
	if star, ok := recv.(*ast.StarExpr); ok {
		recv = star.X
	}
	if id, ok := recv.(*ast.Ident); ok {
		return id.Name + "." + fd.Name.Name
	}
	return fd.Name.Name
}

// F-1 sweep pin: the separate store's budget (nativeRecordBound, the per-role
// selection) bounds only the native window's own pins and the read-back of
// records this node retained (drwaNativeWindowRetention.go). The durable
// replay fallback of RetainedMetaHeader, which serves DRWA block execution,
// keeps the uniform journal frame.
func TestQualClaudeF1NativeRecordBoundOnlyInTheWindow(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	var users []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") || name == "drwaNativeWindowRetention.go" {
			continue
		}
		src, err := os.ReadFile(name)
		require.NoError(t, err)
		f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		require.NoError(t, err)
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "nativeRecordBound" {
				users = append(users, name)
			}
			return true
		})
	}
	require.Empty(t, users)
}

// Ruling on N-2 (per-role budget kept at drwaSelectedMetaResume.go:155):
// the selected-meta replay is reached only from its two owners. The commit
// path (PrepareSelectedMetaContext: a failure fails CommitBlockProposalState,
// a node-local stop) and NativeSelectedMetaPredecessor, whose only
// transaction-path caller propagates the class each return is given at its
// source (process/drwa TestQualClaudeN2SelectedHistoryEntryWrapsNodeLocal;
// lane I item 3). The
// qualification cold reader (qualOP02ColdRead.go) is not on a transaction
// path. A new caller fails this pin.
func TestQualClaudeN2SelectedMetaReplayCallers(t *testing.T) {
	require.Equal(t, map[string]int{
		"drwaSelectedMetaContext.go:drwaFinalityEvidence.PrepareSelectedMetaContext":   1,
		"drwaSelectedMetaReplay.go:drwaFinalityEvidence.NativeSelectedMetaPredecessor": 1,
		"drwaSelectedMetaReplay.go:drwaFinalityEvidence.selectedMetaPredecessor":       4,
		"qualOP02ColdRead.go:op02ColdSelectedMeta":                                     1,
	}, claudeF1FunctionUses(t, "selectedMetaPredecessor", "resumeSelectedMetaPredecessor",
		"NativeSelectedMetaPredecessor", "selectedMetaPredecessorOneRead"))
}
