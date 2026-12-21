package drwa

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Lane I2 (holder decision cause enumeration; coordinator ruling: the
// default branch stays node-local until every cause is enumerated). A raw
// error that leaves the holder decision path unmarked and unlisted is
// joined with vm.ErrDRWAExecution by processorV2: if its cause is
// deterministic the chain halts. Every raw propagation on the decision path
// was enumerated and classified (evidence i2/HOLDER_DECISION_CAUSES.tsv);
// the deterministic reachable ones are decided at source
// (holderLifecycleRefusal, the workset reservation). This pin lists the
// raw error-variable returns of each function on that path, statement by
// statement; any new or changed raw return fails it and must be classified
// before the pin is updated.
func TestQualLaneI2HolderDecisionRawCausesAreEnumerated(t *testing.T) {
	expected := map[string][]string{
		"holderDecisionAdmission.go:(*HolderDecisionAdmission).Admit":                                nil,
		"holderDecisionAdmission.go:(*HolderDecisionAdmission).lifecycleMatrix":                      nil,
		"holderProfileDecisionStage.go:stageOwnedHolderProfileDecision":                              nil,
		"holderNativeRegistry.go:(*HolderNativeWriter).StageOwnedNativeDecision":                     nil,
		"holderNativeRegistry.go:(*HolderNativeWriter).StageOwned":                                   nil,
		"holderNativeWriter.go:stageNativeHolderProfileDecision":                                     nil,
		"holderNativeWriter.go:(*nativeHolderProfileHost).VerifyHolderProfileComposition":            nil,
		"holderNativeDecisionOriginal.go:(*NativeDirectHolderOwner).originalHolderDecisionExecution": nil,
		"holderNativeDecisionOriginal.go:(*NativeDirectHolderOwner).ExecuteHolderDecisionOriginal":   nil,
	}
	got := laneI2RawReturns(t, expected)
	for key := range expected {
		require.Contains(t, got, key, "the function exists")
	}
	require.Equal(t, laneI2HolderRawReturnPin, got)
}

// laneI2RawReturns lists, per function, every return statement whose error
// result is a bare identifier other than nil (err, e, readErr, ...), as
// "line-independent text" of the statement, in source order.
func laneI2RawReturns(t *testing.T, functions map[string][]string) map[string][]string {
	t.Helper()
	fset := token.NewFileSet()
	files := map[string]bool{}
	for key := range functions {
		files[strings.SplitN(key, ":", 2)[0]] = true
	}
	out := map[string][]string{}
	for name := range files {
		file, err := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			id := fn.Name.Name
			if fn.Recv != nil && len(fn.Recv.List) == 1 {
				var b strings.Builder
				require.NoError(t, printer.Fprint(&b, fset, fn.Recv.List[0].Type))
				id = "(" + b.String() + ")." + id
			}
			key := name + ":" + id
			if _, wanted := functions[key]; !wanted {
				continue
			}
			list := []string{}
			var stack []ast.Node
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return false
				}
				stack = append(stack, n)
				ret, ok := n.(*ast.ReturnStmt)
				if !ok || len(ret.Results) == 0 {
					return true
				}
				last, ok := ret.Results[len(ret.Results)-1].(*ast.Ident)
				if !ok || last.Name == "nil" || strings.HasPrefix(last.Name, "Err") ||
					(strings.HasPrefix(last.Name, "err") && len(last.Name) > 3 && last.Name != "readErr") {
					return true
				}
				list = append(list, last.Name+" <- "+laneI2Source(fset, stack, last.Name))
				return true
			})
			out[key] = list
		}
	}
	return out
}

var laneI2HolderRawReturnPin = map[string][]string{
	"holderDecisionAdmission.go:(*HolderDecisionAdmission).Admit": {
		"err <- HolderDecisionKey",
		"err <- in.source.EvaluatedHeaderTimeContext",
		"err <- a.args.Dependencies.VerifyCurrentEpoch",
		"err <- newSetupCurrentHost",
		"err <- newCurrentLocalDependencies",
		"err <- newCurrentLifecycleReader",
		"e <- a.lifecycle",
		"e <- a.verifyNativeHolderPlane",
		"e <- a.verifyHolderPlane",
		"e <- in.fence.VerifyHolderDecisionFence",
		"e <- a.predecessor",
		"e <- writer.verifyHolderDecisionAuthority",
		"e <- in.authority.VerifyHolderDecisionAuthority",
		"e <- in.account.VerifyHolderDecisionAccount",
		"e <- a.predecessor",
		"e <- verifyReadOnlyNativeState",
		"err <- boundary.Execute",
	},
	"holderDecisionAdmission.go:(*HolderDecisionAdmission).lifecycleMatrix": {},
	"holderNativeDecisionOriginal.go:(*NativeDirectHolderOwner).ExecuteHolderDecisionOriginal": {
		"err <- o.originalHolderDecisionExecution",
		"e <- execution.writer.StageOwnedNativeDecision",
		"completeErr <- op.completeHolderSuccess",
		"e <- finish",
		"err <- boundary.executeOwned",
	},
	"holderNativeDecisionOriginal.go:(*NativeDirectHolderOwner).originalHolderDecisionExecution": {
		"err <- o.args.Source.ProtoMarshalizer.Marshal",
		"err <- o.args.Source.ProtoMarshalizer.Unmarshal",
	},
	"holderNativeRegistry.go:(*HolderNativeWriter).StageOwned": {},
	"holderNativeRegistry.go:(*HolderNativeWriter).StageOwnedNativeDecision": {
		"err <- newHolderRecordCodec",
		"err <- in.source.EvaluatedHeaderTimeContext",
		"err <- HolderDecisionKey",
		"err <- c.first",
		"err <- operation.withWrite",
	},
	"holderNativeWriter.go:(*nativeHolderProfileHost).VerifyHolderProfileComposition": {
		"err <- h.records.originItems",
		"err <- actual.verifyHolderProfileComposition",
		"err <- h.proof.VerifyHolderProfileComposition",
		"err <- newHolderRecordCodec",
		"e <- codec.profileKey",
		"e <- codec.profileBody",
		"err <- h.originalCharge",
	},
	"holderNativeWriter.go:stageNativeHolderProfileDecision": {
		"err <- newHolderRecordCodec",
		"err <- codec.profileKey",
		"err <- HolderDecisionKey",
		"e <- op.holderSuccessOriginal.verifyHolderOriginal",
		"err <- importer.executingBlock",
		"err <- source.EvaluatedHeaderTimeContext",
		"err <- context.ExecutionCoordinates",
		"err <- importer.args.Activation",
		"err <- op.withWrite",
		"err <- charge",
		"e <- host.prepareSuccessAssociation",
		"err <- op.withWrite",
		"err <- stageOwnedHolderProfileDecision",
	},
	"holderProfileDecisionStage.go:stageOwnedHolderProfileDecision": {
		"err <- newHolderRecordCodec",
		"err <- HolderDecisionKey",
		"err <- codec.profileKey",
		"err <- records.final",
		"err <- records.final",
		"e <- codec.decisionEnvelope",
		"e <- codec.profileBody",
		"err <- records.originItems",
		"e <- records.final",
		"e <- records.key",
		"e <- records.read",
		"e <- records.originItems",
		"err <- verifySlots",
		"e <- admission.Admit",
		"err <- verifyReadOnlyNativeState",
		"err <- verifySlots",
		"e <- records.encode",
		"e <- codec.fields",
		"e <- records.prepareStage",
		"e <- stage",
		"err <- verifySlots",
		"err <- records.check",
		"e <- records.encode",
		"e <- records.check",
		"err <- op.withWrite",
	},
}

// laneI2Source names the call that last assigned the returned variable
// before the return: the nearest preceding assignment in an enclosing block
// or an enclosing if statement's init.
func laneI2Source(fset *token.FileSet, stack []ast.Node, name string) string {
	assigned := func(stmt ast.Stmt) string {
		a, ok := stmt.(*ast.AssignStmt)
		if !ok {
			return ""
		}
		for _, lhs := range a.Lhs {
			if id, ok := lhs.(*ast.Ident); ok && id.Name == name {
				var b strings.Builder
				_ = printer.Fprint(&b, fset, a.Rhs[0])
				text := b.String()
				if i := strings.IndexByte(text, '('); i > 0 {
					text = text[:i]
				}
				return text
			}
		}
		return ""
	}
	for i := len(stack) - 2; i >= 0; i-- {
		switch s := stack[i].(type) {
		case *ast.IfStmt:
			if s.Init != nil {
				if src := assigned(s.Init); src != "" {
					return src
				}
			}
		case *ast.BlockStmt:
			child := stack[i+1]
			for j := len(s.List) - 1; j >= 0; j-- {
				if s.List[j] == child {
					for k := j - 1; k >= 0; k-- {
						if src := assigned(s.List[k]); src != "" {
							return src
						}
					}
					break
				}
			}
		case *ast.FuncLit:
			if params := s.Type.Params; params != nil {
				for _, field := range params.List {
					for _, id := range field.Names {
						if id.Name == name {
							return "parameter"
						}
					}
				}
			}
		}
	}
	return "?"
}
