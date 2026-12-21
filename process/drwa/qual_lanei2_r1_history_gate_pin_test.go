package drwa

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// REVIEW_RECHECK R-1 after R1 revision 3 and amendment 1 (lane I2, item f).
// The three R-1 sites read holder history through the factory readers:
// ReadNativeRetainedHolderAssociationData (holderCurrentLineage.go),
// ReadHolderSuccessAssociation and HolderDecisionOriginAuthority
// (holderNativeClassProof.go). A decision head (HolderDecisionKeyPrefix) and
// a profile head (holderProfileKeyPrefix) are now served from committed
// current state (currentHolderDecisionSuccess, currentHolderProfileSuccess,
// the association authority), so for them the history reads are
// unreachable: each read sits only in the branch that the two prefix gates
// exclude. This pin keeps each history read inside that branch and fixes
// the exact set of callers of the gated readers, so a new caller with
// another key family is reviewed before it can reach a history read.
func TestQualLaneI2R1HistoryReadsAreGatedForDecisionAndProfileHeads(t *testing.T) {
	src := func(name string) string {
		raw, err := os.ReadFile(name)
		require.NoError(t, err)
		return string(raw)
	}
	lineage := src("holderCurrentLineage.go")
	decision := strings.Index(lineage, "bytes.HasPrefix(key, []byte(HolderDecisionKeyPrefix))")
	profile := strings.Index(lineage, "bytes.HasPrefix(key, []byte(holderProfileKeyPrefix))")
	history := strings.Index(lineage, "source.ReadNativeRetainedHolderAssociationData(")
	require.True(t, decision > 0 && profile > decision && history > profile, "the history read follows both prefix branches")
	require.Contains(t, lineage[profile:history], "} else if available && len(prior.encoded) != 0 {",
		"the history read is the else branch of both prefix gates")

	proof := src("holderNativeClassProof.go")
	gate := strings.Index(proof, "func (c *holderNativeClassOwner) currentDecisionRead(")
	require.Greater(t, gate, 0)
	require.Contains(t, proof[gate:gate+400], "!bytes.HasPrefix(key, []byte(HolderDecisionKeyPrefix)) && !bytes.HasPrefix(key, []byte(holderProfileKeyPrefix))")
	read := strings.Index(proof, "source.ReadHolderSuccessAssociation(")
	require.Greater(t, read, 0)
	window := proof[read-900 : read]
	require.Contains(t, window, "if current && bytes.HasPrefix(key, []byte(holderProfileKeyPrefix)) {")
	require.Contains(t, window, "if current {")
	origin := strings.Index(proof, "c.inventory.HolderDecisionOriginAuthority(")
	require.Greater(t, origin, 0)
	require.Contains(t, proof[origin-400:origin], "c.currentDecisionRead(f, key) {")
	require.Contains(t, proof[origin-400:origin], "} else {")

	require.Equal(t, []string{
		"holderCurrentLineage.go:verifyCurrentHolderLineage",
		"holderFinalDecisionReader.go:readCurrentFinalDecision",
		"holderFinalDecisionReader.go:verifyCurrentFinalProfile",
		"holderNativeClassProof.go:canonical",
	}, laneI2Callers(t, "currentHolderLineage"))
}

func laneI2Callers(t *testing.T, callee string) []string {
	t.Helper()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	set := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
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
				var b strings.Builder
				_ = printer.Fprint(&b, fset, call.Fun)
				if strings.HasSuffix(b.String(), "."+callee) || b.String() == callee {
					set[name+":"+fn.Name.Name] = true
				}
				return true
			})
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
