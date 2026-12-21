package systemSmartContracts

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// qualAR18ParentAcknowledge is acknowledgeDRWARegistryDelta exactly as it is in
// the parent commit bfb06bbe001fda1193fb4dd46b1e01e030051a9f
// (vm/systemSmartContracts/drwaPublicCall.go), before the Q04 diagnostic.
const qualAR18ParentAcknowledge = `package systemSmartContracts

func (host *vmContext) acknowledgeDRWARegistryDelta(input *vmcommon.ContractCallInput) (uint64, bool) {
	if !host.drwaClassifierConfigured || input == nil || input.CallType != vmData.AsynchronousCallBack ||
		input.Function != drwaRegistryAcknowledgmentFunction || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) {
		return 0, false
	}
	owner, reads := host.drwaClassifier.(vm.DRWARegistryAcknowledger)
	if !reads {
		return 0, false
	}
	completion, err := owner.AcknowledgeDRWARegistryDelta(host.userAccountsDB, input)
	return completion, err == nil
}
`

// qualAR18R3Acknowledge is the parent with the REVIEW_RECHECK R-3 change
// only: the results gain the acknowledgement's class (error) and each return
// gains its third value. No other statement differs from the parent's.
const qualAR18R3Acknowledge = `package systemSmartContracts

func (host *vmContext) acknowledgeDRWARegistryDelta(input *vmcommon.ContractCallInput) (uint64, bool, error) {
	if !host.drwaClassifierConfigured || input == nil || input.CallType != vmData.AsynchronousCallBack ||
		input.Function != drwaRegistryAcknowledgmentFunction || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) {
		return 0, false, nil
	}
	owner, reads := host.drwaClassifier.(vm.DRWARegistryAcknowledger)
	if !reads {
		return 0, false, nil
	}
	completion, err := owner.AcknowledgeDRWARegistryDelta(host.userAccountsDB, input)
	return completion, err == nil, drwaAcknowledgmentFailure(err)
}
`

func qualAR18Function(t *testing.T, fset *token.FileSet, name string, file *ast.File) *ast.FuncDecl {
	t.Helper()
	for _, decl := range file.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Name.Name == name {
			return f
		}
	}
	require.Fail(t, "function not found", name)
	return nil
}

func qualAR18Print(t *testing.T, fset *token.FileSet, node any) string {
	t.Helper()
	var out bytes.Buffer
	require.NoError(t, format.Node(&out, fset, node))
	return out.String()
}

func qualAR18Returns(t *testing.T, fset *token.FileSet, node ast.Node) []string {
	t.Helper()
	var returns []string
	ast.Inspect(node, func(n ast.Node) bool {
		if r, ok := n.(*ast.ReturnStmt); ok {
			returns = append(returns, qualAR18Print(t, fset, r))
		}
		return true
	})
	return returns
}

// Q04-R2: the candidate's acknowledgeDRWARegistryDelta is the parent's with
// exactly one inserted statement, `if err != nil { host.recordDRWAAcknowledgmentFailure(owner, input, err) }`,
// before its final return. Every other statement is the parent's; the
// inserted statement returns, assigns and declares nothing.
//
// REVIEW_RECHECK R-3 changes two assertions, and only them: the signature
// and the return statements are those of qualAR18R3Acknowledge, which is the
// parent with the results gaining error and each return gaining its third
// value (nil twice; drwaAcknowledgmentFailure(err)). Q04-R2's premise "the
// contract's answer, gas and output are unchanged" holds for a deterministic
// refusal; for a node-local or pending one the caller now fails the block.
func TestQualAR18Q04AcknowledgeReturnsUnchangedFromParent(t *testing.T) {
	fset := token.NewFileSet()
	current, err := parser.ParseFile(fset, "drwaPublicCall.go", nil, 0)
	require.NoError(t, err)
	parentFile, err := parser.ParseFile(fset, "parent.go", qualAR18ParentAcknowledge, 0)
	require.NoError(t, err)
	r3File, err := parser.ParseFile(fset, "r3.go", qualAR18R3Acknowledge, 0)
	require.NoError(t, err)
	now := qualAR18Function(t, fset, "acknowledgeDRWARegistryDelta", current)
	parent := qualAR18Function(t, fset, "acknowledgeDRWARegistryDelta", parentFile)
	before := qualAR18Function(t, fset, "acknowledgeDRWARegistryDelta", r3File)

	signature := func(f *ast.FuncDecl) string {
		header := *f
		header.Body, header.Doc = nil, nil
		return qualAR18Print(t, fset, &header)
	}
	require.Equal(t, []string{"return 0, false", "return 0, false", "return completion, err == nil"}, qualAR18Returns(t, fset, parent))
	// The R-3 reference is the parent with exactly the results and returns changed.
	require.Equal(t, strings.Replace(signature(parent), "(uint64, bool)", "(uint64, bool, error)", 1), signature(before))
	require.Len(t, before.Body.List, len(parent.Body.List))
	for i, statement := range parent.Body.List {
		if len(qualAR18Returns(t, fset, statement)) == 0 {
			require.Equal(t, qualAR18Print(t, fset, statement), qualAR18Print(t, fset, before.Body.List[i]), "R-3 statement %d", i)
		}
	}
	require.Equal(t, signature(before), signature(now), "receiver, name, parameters and results")
	require.Equal(t, []string{"return 0, false, nil", "return 0, false, nil", "return completion, err == nil, drwaAcknowledgmentFailure(err)"},
		qualAR18Returns(t, fset, before))
	require.Equal(t, qualAR18Returns(t, fset, before), qualAR18Returns(t, fset, now), "return statements and returned expressions")

	parentStatements, statements := before.Body.List, now.Body.List
	require.Len(t, statements, len(parentStatements)+1)
	at := len(parentStatements) - 1
	for i, statement := range parentStatements {
		j := i
		if i >= at {
			j = i + 1
		}
		require.Equal(t, qualAR18Print(t, fset, statement), qualAR18Print(t, fset, statements[j]), "statement %d", i)
	}
	inserted, ok := statements[at].(*ast.IfStmt)
	require.True(t, ok, "the inserted statement is an if")
	require.Nil(t, inserted.Init)
	require.Nil(t, inserted.Else)
	require.Equal(t, "err != nil", qualAR18Print(t, fset, inserted.Cond))
	require.Len(t, inserted.Body.List, 1)
	require.Equal(t, "host.recordDRWAAcknowledgmentFailure(owner, input, err)", qualAR18Print(t, fset, inserted.Body.List[0]))
	ast.Inspect(inserted, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.ReturnStmt, *ast.AssignStmt, *ast.DeclStmt, *ast.IncDecStmt:
			require.Fail(t, "the inserted statement must not return, assign or declare")
		}
		return true
	})
}
