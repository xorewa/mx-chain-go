package drwa

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Invariant I3 (ERROR_CLASS_RULES r1 §1.5): every mapping of a DRWA error to
// a public outcome, a stop or a latch decides the class through the one
// classifier (vm.ClassOfDRWAError) or one of its thin wrappers
// (nodeLocalFault, keepNodeLocalFault, vm.DRWAKeepClass, vm.DRWAMarkNodeLocal,
// vm.IsDRWAHookFailure). This pin requires that of each listed mapping
// function; the behaviour of each is covered by its own three-class tests
// (pending, node-local, deterministic):
//   - holderDecisionOutcome: TestQualClaudeS1NodeLocalCauseNeverBecomesAPublicRefusal,
//     TestQualLaneIContentRefusalCompositionInHolderDecisionOutcome,
//     TestQualClaudeN1* pending composition;
//   - ExecuteOriginal: TestQualLaneIContentRefusalComposition* (real owner);
//   - holderLifecycleRefusal, holderC01PolicyData: qual_lanei2_* tests;
//   - drwaAcknowledgmentFailure, retainDRWAExecutionError: vm/systemSmartContracts
//     REVIEW_RECHECK R-3 tests and TestQualClaudeN2PendingNativeWorkIsNeverLatched;
//   - noteDRWAHookFailure, beginDRWAHookTransaction: hooks and processorV2
//     R-4 latch tests (qual_lanei_r4_*).
func TestQualLaneI2EveryMappingUsesTheOneClassifier(t *testing.T) {
	classifiers := []string{"vm.ClassOfDRWAError(", "ClassOfDRWAError(", "nodeLocalFault(", "keepNodeLocalFault(", "vm.DRWAKeepClass(",
		"vm.DRWAMarkNodeLocal(", "vm.IsDRWAHookFailure(", "DRWAMarkNodeLocal(",
		// The System VM latch receives only causes already classified by
		// its callers (BLAST_RADIUS drwaPublicCall.go:215, UNREACHABLE) and
		// separates pending work (I5).
		"errors.Is(err, vm.ErrDRWANativeWorkPending)"}
	sites := map[string]string{
		"holderNativeDecisionOriginal.go":                                "holderDecisionOutcome",
		"directHolderNativeOwner.go":                                     "ExecuteOriginal",
		"holderDecisionAdmission.go":                                     "holderLifecycleRefusal",
		"holderCurrentC01Policy.go":                                      "holderC01PolicyData",
		"../../vm/systemSmartContracts/drwaPublicCall.go":                "drwaAcknowledgmentFailure",
		"../../vm/systemSmartContracts/drwaPublicCall.go#retain":         "retainDRWAExecutionError",
		"../../process/smartContract/hooks/drwaHookLatch.go":             "noteDRWAHookFailure",
		"../../process/smartContract/hooks/drwaHookLatch.go#end":         "EndDRWATransaction",
		"../../process/smartContract/processorV2/drwaHookTransaction.go": "beginDRWAHookTransaction",
	}
	fset := token.NewFileSet()
	for key, function := range sites {
		path := strings.SplitN(key, "#", 2)[0]
		file, err := parser.ParseFile(fset, filepath.FromSlash(path), nil, 0)
		require.NoError(t, err, path)
		found := false
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != function || fn.Body == nil {
				continue
			}
			found = true
			var b strings.Builder
			require.NoError(t, printer.Fprint(&b, fset, fn.Body))
			uses := false
			for _, c := range classifiers {
				uses = uses || strings.Contains(b.String(), c)
			}
			// The R-4 entry delegates to the hook latch, which classifies.
			if function == "beginDRWAHookTransaction" {
				uses = uses || strings.Contains(b.String(), "EndDRWATransaction()")
			}
			require.True(t, uses, "%s %s decides the class through the one classifier", path, function)
		}
		require.True(t, found, "%s %s exists", path, function)
	}
}
