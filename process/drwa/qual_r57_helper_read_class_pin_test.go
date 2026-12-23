package drwa

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Round 57 (Y02 final review, High): the store-class pin
// TestQualLaneI3Item3StoreErrorsClassifiedBeforeMapping judges the direct
// trie and storer calls. A helper that reads this node's state through them
// (lifecycleSealRead, lifecycleSealCEB, liveTokenActions, g.read, ...)
// returns the same evidence-carrying error. This pin extends the trie-family
// judgement to every such helper read of process/drwa: after
// `..., err := helper(...)`, a branch `if err != nil` (alone or joined with
// ||) must propagate or classify the error. It must not return a non-error
// result with a nil error (swallowed into a boolean or zero value) or
// replace the error by a bare content sentinel (flattened).
//
// A helper read is a production function or method of process/drwa whose
// last result is an error and whose body calls a trie-family callee
// (laneI3StoreTrieCalls) or another helper read (fixed point, by callee
// name). Remaining sites are allow-listed with a reason a reviewer can check.

func laneR57HelperFiles(t *testing.T) []string {
	t.Helper()
	matches, err := filepath.Glob("*.go")
	require.NoError(t, err)
	var files []string
	for _, m := range matches {
		if !strings.HasSuffix(m, "_test.go") {
			files = append(files, m)
		}
	}
	require.NotEmpty(t, files)
	return files
}

func laneR57ReturnsError(fd *ast.FuncDecl) bool {
	if fd.Type.Results == nil || len(fd.Type.Results.List) == 0 {
		return false
	}
	last := fd.Type.Results.List[len(fd.Type.Results.List)-1].Type
	id, ok := last.(*ast.Ident)
	return ok && id.Name == "error"
}

// laneR57Callee resolves a call to its in-package function or method, or
// nil (an external, interface or unresolved callee).
func laneR57Callee(info *types.Info, call *ast.CallExpr) *types.Func {
	var id *ast.Ident
	switch f := call.Fun.(type) {
	case *ast.SelectorExpr:
		id = f.Sel
	case *ast.Ident:
		id = f
	case *ast.IndexExpr:
		if x, ok := f.X.(*ast.Ident); ok {
			id = x
		}
	}
	if id == nil {
		return nil
	}
	fn, _ := info.Uses[id].(*types.Func)
	if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != sp279DRWAPath {
		return nil
	}
	return fn.Origin()
}

// laneR57ReadSeeds are the reads of the trie and accounts family
// (laneI3StoreTrieCalls without its writes and commits).
var laneR57ReadSeeds = map[string]bool{
	"RetrieveValue": true, "GetExistingAccount": true, "LoadAccount": true, "GetAccountFromBytes": true,
	"Recreate": true, "GetTrie": true, "RootHash": true,
}

// laneR57IsReader: a declared helper read, or a method of an in-package
// interface that a declared helper-read method of the same name implements
// (Round 57: interface calls such as host.CurrentFences).
func laneR57IsReader(readers map[*types.Func]bool, fn *types.Func) bool {
	if readers[fn] {
		return true
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return false
	}
	if _, isInterface := sig.Recv().Type().Underlying().(*types.Interface); !isInterface {
		return false
	}
	for reader := range readers {
		if rs, ok := reader.Type().(*types.Signature); ok && rs.Recv() != nil && reader.Name() == fn.Name() {
			return true
		}
	}
	return false
}

// laneR57FuncValueRead: a call through a function value that reads this
// node's state: the package's retainedRead, or a value of the RetrieveValue
// shape func(key) ([]byte, uint32, error) (Round 57).
func laneR57FuncValueRead(info *types.Info, call *ast.CallExpr) bool {
	tv, ok := info.Types[call.Fun]
	if !ok || tv.Type == nil {
		return false
	}
	if named, ok := tv.Type.(*types.Named); ok && named.Obj().Name() == "retainedRead" {
		return true
	}
	// The read of a scoped admission head (scopedAdmissionHead.read).
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "read" {
		if field, ok := info.Uses[sel.Sel].(*types.Var); ok && field.IsField() {
			if s, ok := info.Types[sel.X]; ok && s.Type != nil && strings.Contains(types.TypeString(s.Type, nil), "scopedAdmissionHead") {
				return true
			}
		}
	}
	sig, ok := tv.Type.Underlying().(*types.Signature)
	if !ok || sig.Results().Len() != 3 {
		return false
	}
	return types.TypeString(sig.Results().At(0).Type(), nil) == "[]byte" &&
		types.TypeString(sig.Results().At(1).Type(), nil) == "uint32" &&
		types.TypeString(sig.Results().At(2).Type(), nil) == "error"
}

type laneR57Decl struct {
	name string
	fd   *ast.FuncDecl
	obj  *types.Func
}

// laneR57HelperReads is the fixed point of helper reads over the typed
// declarations: a function with an error result that calls a trie-family
// callee outside this package or another helper read.
func laneR57HelperReads(info *types.Info, decls []laneR57Decl) map[*types.Func]bool {
	readers := map[*types.Func]bool{}
	for changed := true; changed; {
		changed = false
		for _, d := range decls {
			if d.obj == nil || readers[d.obj] || !laneR57ReturnsError(d.fd) {
				continue
			}
			found := false
			ast.Inspect(d.fd.Body, func(x ast.Node) bool {
				if call, ok := x.(*ast.CallExpr); ok {
					fn := laneR57Callee(info, call)
					if fn == nil && (laneR57ReadSeeds[laneI2CalleeName(call)] || laneR57FuncValueRead(info, call)) || fn != nil && laneR57IsReader(readers, fn) {
						found = true
					}
				}
				return !found
			})
			if found {
				readers[d.obj] = true
				changed = true
			}
		}
	}
	return readers
}

func laneR57HelperViolationsIn(t *testing.T, files []string, overlay map[string]string) ([]string, map[string]bool) {
	t.Helper()
	fset := token.NewFileSet()
	var parsed []*ast.File
	for _, path := range files {
		var src interface{}
		if text, ok := overlay[path]; ok {
			src = text
		}
		file, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
		require.NoError(t, err)
		parsed = append(parsed, file)
	}
	pkg, info := sp279CheckPackage(fset, parsed, &sp279Importer{external: map[string]*types.Package{}}, sp279DRWAPath)
	require.NotNil(t, pkg)
	var decls []laneR57Decl
	for i, file := range parsed {
		for _, decl := range file.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok && fd.Body != nil {
				obj, _ := info.Defs[fd.Name].(*types.Func)
				decls = append(decls, laneR57Decl{filepath.Base(files[i]) + ":" + laneI3FuncName(fd), fd, obj})
			}
		}
	}
	readers := laneR57HelperReads(info, decls)
	names := map[string]bool{}
	for fn := range readers {
		names[fn.Name()] = true
	}
	family := func(call *ast.CallExpr) (bool, bool) {
		fn := laneR57Callee(info, call)
		return false, fn != nil && laneR57IsReader(readers, fn) || fn == nil && laneR57FuncValueRead(info, call)
	}
	var out []string
	for _, d := range decls {
		bodies := []struct {
			name string
			body *ast.BlockStmt
		}{{d.name, d.fd.Body}}
		n := 0
		ast.Inspect(d.fd.Body, func(x ast.Node) bool {
			if lit, ok := x.(*ast.FuncLit); ok {
				n++
				bodies = append(bodies, struct {
					name string
					body *ast.BlockStmt
				}{fmt.Sprintf("%s.func%d", d.name, n), lit.Body})
			}
			return true
		})
		for _, b := range bodies {
			for _, v := range laneI3StoreScanWith(t, fset, b.name, b.body, family) {
				// The two judged outcomes of this pin: a non-error result
				// with a nil error in a checked branch, or a bare sentinel.
				if strings.Contains(v, " swallowed ") || strings.Contains(v, " flattened ") {
					out = append(out, v)
				}
			}
			out = append(out, laneR57LoopDrops(fset, b.name, b.body, family)...)
			out = append(out, laneR57InlineDrops(fset, b.name, b.body, family)...)
			out = append(out, laneR57Discards(fset, b.name, b.body, family)...)
		}
	}
	sort.Strings(out)
	return out, names
}

// laneR57LoopDrops reports, in a loop, a helper or store read whose error is
// dropped by `continue` in a branch `if err != nil` (alone or joined with ||)
// that does not use the error, when the function returns a bare sentinel
// after the loop: the error's class is lost to that sentinel.
func laneR57LoopDrops(fset *token.FileSet, name string, body *ast.BlockStmt, family func(*ast.CallExpr) (bool, bool)) []string {
	var out []string
	laneI3Walk(body, func(x ast.Node) bool {
		var loopBody *ast.BlockStmt
		switch l := x.(type) {
		case *ast.ForStmt:
			loopBody = l.Body
		case *ast.RangeStmt:
			loopBody = l.Body
		default:
			return true
		}
		loopEnd := x.End()
		sentinelAfter := false
		laneI3Walk(body, func(y ast.Node) bool {
			if ret, ok := y.(*ast.ReturnStmt); ok && ret.Pos() > loopEnd && len(ret.Results) > 0 {
				if id, ok := ret.Results[len(ret.Results)-1].(*ast.Ident); ok && id.Name != "nil" {
					sentinelAfter = true
				}
			}
			return true
		})
		if !sentinelAfter {
			return true
		}
		for i, stmt := range loopBody.List {
			a, ok := stmt.(*ast.AssignStmt)
			if !ok || len(a.Rhs) != 1 {
				continue
			}
			call, ok := a.Rhs[0].(*ast.CallExpr)
			if !ok {
				continue
			}
			isRaw, isTrie := family(call)
			if !isRaw && !isTrie && !laneI3StoreTrieCalls[laneI2CalleeName(call)] && !laneI3StoreRawCalls[laneI2CalleeName(call)] {
				continue
			}
			id, ok := a.Lhs[len(a.Lhs)-1].(*ast.Ident)
			if !ok || id.Name == "_" {
				continue
			}
			reported := false
			for _, next := range loopBody.List[i+1:] {
				ifs, ok := next.(*ast.IfStmt)
				if !ok || ifs.Cond == nil || !laneR57NotNil(ifs.Cond, id.Name) {
					continue
				}
				uses, drops := false, false
				for _, inner := range ifs.Body.List {
					if br, ok := inner.(*ast.BranchStmt); ok && br.Tok == token.CONTINUE {
						drops = true
						continue
					}
					if laneI3Mentions(inner, id.Name) {
						uses = true
					}
				}
				if drops && !uses {
					out = append(out, fmt.Sprintf("%s dropped-continue %s(%s) (line %d)", name, laneI2CalleeName(call), id.Name, fset.Position(ifs.Pos()).Line))
					reported = true
				}
				break
			}
			// Implicit drop: the error is only ever compared with nil in the
			// rest of the loop and never used after it, so a failing
			// iteration falls through to the next one.
			if !reported && laneR57OnlyNilCompared(loopBody.List[i+1:], id.Name) && !laneR57UsedAfter(body, loopEnd, id.Name) {
				out = append(out, fmt.Sprintf("%s dropped-continue %s(%s) (line %d)", name, laneI2CalleeName(call), id.Name, fset.Position(a.Pos()).Line))
			}
		}
		return true
	})
	return out
}

// laneR57OnlyNilCompared reports that v occurs in stmts, and only as an
// operand of a comparison with nil.
func laneR57OnlyNilCompared(stmts []ast.Stmt, v string) bool {
	seen, other := false, false
	for _, stmt := range stmts {
		compared := map[*ast.Ident]bool{}
		ast.Inspect(stmt, func(x ast.Node) bool {
			if b, ok := x.(*ast.BinaryExpr); ok && (b.Op == token.EQL || b.Op == token.NEQ) {
				if id, ok := b.X.(*ast.Ident); ok && id.Name == v {
					if n, ok := b.Y.(*ast.Ident); ok && n.Name == "nil" {
						compared[id] = true
					}
				}
			}
			if id, ok := x.(*ast.Ident); ok && id.Name == v {
				if compared[id] {
					seen = true
				} else {
					other = true
				}
			}
			return true
		})
	}
	return seen && !other
}

// laneR57UsedAfter reports a mention of v after position end in body.
func laneR57UsedAfter(body *ast.BlockStmt, end token.Pos, v string) bool {
	used := false
	ast.Inspect(body, func(x ast.Node) bool {
		if id, ok := x.(*ast.Ident); ok && id.Name == v && id.Pos() > end {
			used = true
		}
		return !used
	})
	return used
}

// laneR57InlineDrops reports a helper or store read whose error result is
// compared with nil inline in an if condition (`read(...) != nil`): the
// error is never bound, so its class cannot reach the branch's result.
func laneR57InlineDrops(fset *token.FileSet, name string, body *ast.BlockStmt, family func(*ast.CallExpr) (bool, bool)) []string {
	var out []string
	seen := map[token.Pos]bool{}
	laneI3Walk(body, func(x ast.Node) bool {
		// Any comparison, in a condition or an assignment
		// (`ok = ok && read() == nil`).
		ast.Inspect(x, func(y ast.Node) bool {
			if _, isLit := y.(*ast.FuncLit); isLit {
				return false
			}
			b, ok := y.(*ast.BinaryExpr)
			if !ok || (b.Op != token.NEQ && b.Op != token.EQL) {
				return true
			}
			call, isCall := b.X.(*ast.CallExpr)
			n, isNil := b.Y.(*ast.Ident)
			if !isCall || !isNil || n.Name != "nil" {
				return true
			}
			isRaw, isTrie := family(call)
			if (isRaw || isTrie) && !seen[b.Pos()] {
				seen[b.Pos()] = true
				out = append(out, fmt.Sprintf("%s inline-dropped %s() (line %d)", name, laneI2CalleeName(call), fset.Position(b.Pos()).Line))
			}
			return true
		})
		return false
	})
	return out
}

// laneR57Discards reports a helper or store read whose error result is
// discarded: `_ = read()`, `v, _ := read()`, or a read called as a
// statement with its result unused.
func laneR57Discards(fset *token.FileSet, name string, body *ast.BlockStmt, family func(*ast.CallExpr) (bool, bool)) []string {
	var out []string
	report := func(call *ast.CallExpr, pos token.Pos) {
		isRaw, isTrie := family(call)
		if isRaw || isTrie || laneR57ReadSeeds[laneI2CalleeName(call)] {
			out = append(out, fmt.Sprintf("%s discarded %s() (line %d)", name, laneI2CalleeName(call), fset.Position(pos).Line))
		}
	}
	laneI3Walk(body, func(x ast.Node) bool {
		switch s := x.(type) {
		case *ast.ExprStmt:
			if call, ok := s.X.(*ast.CallExpr); ok {
				report(call, s.Pos())
			}
		case *ast.AssignStmt:
			if len(s.Rhs) != 1 {
				return true
			}
			call, ok := s.Rhs[0].(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := s.Lhs[len(s.Lhs)-1].(*ast.Ident); ok && id.Name == "_" {
				report(call, s.Pos())
			}
		}
		return true
	})
	return out
}

// laneR57NotNil reports `v != nil` in cond, alone or joined with ||.
func laneR57NotNil(cond ast.Expr, v string) bool {
	switch c := cond.(type) {
	case *ast.ParenExpr:
		return laneR57NotNil(c.X, v)
	case *ast.BinaryExpr:
		if c.Op == token.LOR {
			return laneR57NotNil(c.X, v) || laneR57NotNil(c.Y, v)
		}
		if c.Op == token.NEQ {
			id, isID := c.X.(*ast.Ident)
			nilID, isNil := c.Y.(*ast.Ident)
			return isID && isNil && id.Name == v && nilID.Name == "nil"
		}
	}
	return false
}

func TestQualR57HelperReadErrorsNotSwallowed(t *testing.T) {
	got, readers := laneR57HelperViolationsIn(t, laneR57HelperFiles(t), nil)
	// The fixed point holds the helpers of the Y02 finding.
	for _, name := range []string{"lifecycleSealRead", "lifecycleSealCEB", "liveTokenActions", "read", "systemAccount", "terminalRetirementRetained"} {
		require.True(t, readers[name], name)
	}
	sites := map[string][]string{}
	for _, v := range got {
		f := strings.Fields(v)
		sites[f[0]] = append(sites[f[0]], f[1]+" "+f[2])
	}
	for fn := range sites {
		sort.Strings(sites[fn])
	}
	t.Logf("helper reads: %d; sites: %d in %d functions", len(readers), len(got), len(sites))
	for _, v := range got {
		t.Log(v)
	}
	var open []string
	for _, v := range got {
		fn := v[:strings.Index(v, " ")]
		if _, ok := laneR57HelperAllowed[fn]; !ok {
			open = append(open, v)
		}
	}
	require.Empty(t, open, "a helper read error is swallowed or flattened: return it at source, or allow-list the function with its reason")
	require.Equal(t, laneR57HelperAllowedSites, sites, "a site changed in an allow-listed function")
	for fn := range laneR57HelperAllowed {
		_, ok := sites[fn]
		require.True(t, ok, "allow-listed function without a remaining site: %s", fn)
	}
	laneY17ConfigFaultCausePin(t)
}

// Pin the cross-package fault class as well as helper reads. A fallible
// operation's error must remain in the returned chain when its branch
// constructs a configuration fault. The semantic classification of each
// caller is reviewed separately in the Y17 sweep.
func laneY17ConfigFaultCausePin(t *testing.T) {
	t.Helper()
	var flattened []string
	for _, dir := range []string{".", "../../factory/processing"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		require.NoError(t, err)
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			fs := token.NewFileSet()
			file, parseErr := parser.ParseFile(fs, path, nil, 0)
			require.NoError(t, parseErr)
			ast.Inspect(file, func(node ast.Node) bool {
				branch, ok := node.(*ast.IfStmt)
				if !ok {
					return true
				}
				var causes []string
				ast.Inspect(branch.Cond, func(n ast.Node) bool {
					cmp, ok := n.(*ast.BinaryExpr)
					if !ok || cmp.Op != token.NEQ {
						return true
					}
					id, left := cmp.X.(*ast.Ident)
					nilID, right := cmp.Y.(*ast.Ident)
					if left && right && nilID.Name == "nil" &&
						(id.Name == "err" || id.Name == "e" || strings.HasSuffix(id.Name, "Err")) {
						causes = append(causes, id.Name)
					}
					return true
				})
				if len(causes) == 0 {
					return true
				}
				for _, stmt := range branch.Body.List {
					ret, ok := stmt.(*ast.ReturnStmt)
					if !ok {
						continue
					}
					hasFault, hasCause := false, false
					for _, result := range ret.Results {
						ast.Inspect(result, func(n ast.Node) bool {
							if id, ok := n.(*ast.Ident); ok {
								for _, cause := range causes {
									if id.Name == cause {
										hasCause = true
									}
								}
							}
							if call, ok := n.(*ast.CallExpr); ok {
								if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "DRWAConfigFault" {
									hasFault = true
								}
							}
							return true
						})
					}
					if hasFault && !hasCause {
						flattened = append(flattened, fmt.Sprintf("%s:%d", path, fs.Position(ret.Pos()).Line))
					}
				}
				return true
			})
		}
	}
	require.Empty(t, flattened, "a fallible error is discarded by DRWAConfigFault")
}

// laneR57HelperAllowed: functions whose remaining sites keep the class,
// with the reason. Every other site of the Round 57 sweep returns the helper
// error or keepNodeLocalFault(err, sentinel) (vm.DRWAKeepClass: a
// deterministic cause is still the sentinel; a node-local cause is marked and
// a pending cause kept).
var laneR57HelperAllowed = map[string]string{
	"activationIngress.go:ActivationIngress.activate":                                                   "propagated: failure := err is the returned journal error (activationIngress.go:228-235); the sentinel replaces only a nil err",
	"d16AccountInventory.go:D16CanonicalMinimumGenesis":                                                 "C: D16 startup qualification observation (drwaNetworkIdentityStartup.go:274); nil is 'not observable', as laneI3StoreAllowed",
	"d16AccountInventory.go:D16CanonicalRegistryInventory":                                              "C: D16 startup qualification observation (drwaNetworkIdentityStartup.go:272); nil is 'not observable', as laneI3StoreAllowed",
	"holderNativeWriter.go:stageNativeHolderProfileDecision":                                            "branch taken only when err == nil (holderNativeWriter.go:294, 297): no helper error is replaced",
	"holderStartupStoreCheck.go:FinalityImport.checkHolderStoreAtStartup":                               "branch taken only when err == nil (holderStartupStoreCheck.go:49); every error is DRWAConfigFault joined with the cause",
	"nativeConvergenceRecordOwner.go:NativeConvergenceRecordOwner.VerifyTransition.func1":               "branch taken only when requalificationErr == nil; a non-deterministic requalificationErr is returned with its class (nativeConvergenceRecordOwner.go:105-114)",
	"sourceReceipt.go:ConvergenceHost.ReadCanonicalSourceReceipt":                                       "P: readAbsentFrom is the absence proof over the same authenticated witness as readFrom (resultAccountAbsence.go:60); its success gives NotFound with readFrom's class kept, its failure returns readFrom's error (sourceReceipt.go:314-319)",
	"nativeDirectFTPaidIndexCanonical.go:ConvergenceHost.ReadCanonicalDirectFTPaidIndex":                "P: readAbsentFrom (inline) is the absence proof over the same authenticated witness as readFrom; its failure returns readFrom's error. Absence proven: the nil-error result needs readAbsentFrom over the same authenticated witness to succeed; otherwise err is returned (nativeDirectFTPaidIndexCanonical.go:76-80)",
	"registrationAckSourceRetention.go:RegistrationAckWitnessService.acquireRetainedRegistrationSource": "branch taken only when acquireErr == nil (registrationAckSourceRetention.go:253)",
	"registrationAckNativeProducer.go:RegistrationAckWitnessService.runNativeRegistrationProducer":      "background producer worker: each attempt's result is discarded by design and retried on the next wake; it produces no outcome (registrationAckNativeProducer.go:160-174)",
	"registrationAckWitnessService.go:RegistrationAckWitnessService.captureSelectedRegistrationAck":     "propagated: returns the helper error currentErr of verifyRegistrationSourceItem, not a sentinel (registrationAckWitnessService.go:188-189); the early source capture is retention only and its result is discarded while the original error is returned (:180-183, :219-221): returns the helper error currentErr of verifyRegistrationSourceItem, not a sentinel (registrationAckWitnessService.go:188-189)",
}

var laneR57HelperAllowedSites = map[string][]string{
	"activationIngress.go:ActivationIngress.activate":                                                   {"flattened activateFromReadinessOwned(err)"},
	"d16AccountInventory.go:D16CanonicalMinimumGenesis":                                                 {"swallowed readMinimumGenesisItems(err)", "swallowed systemAccount(err)"},
	"d16AccountInventory.go:D16CanonicalRegistryInventory":                                              {"swallowed registrationCount(err)", "swallowed systemAccount(err)"},
	"holderNativeWriter.go:stageNativeHolderProfileDecision":                                            {"flattened stageOwnedHolderProfileDecision(err)", "flattened stageOwnedHolderProfileDecision(err)"},
	"holderStartupStoreCheck.go:FinalityImport.checkHolderStoreAtStartup":                               {"swallowed verifyHolderStoreRecords(err)"},
	"nativeConvergenceRecordOwner.go:NativeConvergenceRecordOwner.VerifyTransition.func1":               {"swallowed verifyRequalification(requalificationErr)"},
	"nativeDirectFTPaidIndexCanonical.go:ConvergenceHost.ReadCanonicalDirectFTPaidIndex":                {"inline-dropped readAbsentFrom()", "swallowed readFrom(err)"},
	"sourceReceipt.go:ConvergenceHost.ReadCanonicalSourceReceipt":                                       {"inline-dropped readAbsentFrom()"},
	"registrationAckSourceRetention.go:RegistrationAckWitnessService.acquireRetainedRegistrationSource": {"swallowed acquireNativeWitnessWithSource(acquireErr)"},
	"registrationAckNativeProducer.go:RegistrationAckWitnessService.runNativeRegistrationProducer":      {"discarded captureNativeRegistrationLeg()"},
	"registrationAckWitnessService.go:RegistrationAckWitnessService.captureSelectedRegistrationAck":     {"discarded captureRegistrationSource()", "discarded captureRegistrationSource()", "flattened acquireNativeWitness(err)"},
}

// Negative control: the pin reports the Y02 pattern (a helper read error
// joined with a content check and returned as (false, nil)) and a bare
// sentinel replacement, and accepts the returned and the kept-class forms.
func TestQualR57HelperReadPinNegativeControl(t *testing.T) {
	const synthetic = `package drwa

import (
	"errors"

	"github.com/multiversx/mx-chain-go/state"
)

var errSynthetic = errors.New("synthetic")

type syntheticReader struct{ account state.UserAccountHandler }

func (s *syntheticReader) read(key []byte) ([]byte, error) {
	v, _, err := s.account.RetrieveValue(key)
	return v, err
}

func (s *syntheticReader) swallowed(key []byte) (bool, error) {
	v, err := s.read(key)
	if err != nil || len(v) == 0 {
		return false, nil
	}
	return true, nil
}

func (s *syntheticReader) flattened(key []byte) ([]byte, error) {
	v, err := s.read(key)
	if err != nil {
		return nil, errSynthetic
	}
	return v, nil
}

func (s *syntheticReader) kept(key []byte) ([]byte, error) {
	v, err := s.read(key)
	if err != nil {
		return nil, keepNodeLocalFault(err, errSynthetic)
	}
	return v, nil
}

func (s *syntheticReader) returned(key []byte) (bool, error) {
	v, err := s.read(key)
	if err != nil {
		return false, err
	}
	return len(v) != 0, nil
}

func keepNodeLocalFault(cause, refusal error) error { return refusal }
`
	got, readers := laneR57HelperViolationsIn(t, []string{"synthetic.go"}, map[string]string{"synthetic.go": synthetic})
	require.True(t, readers["read"])
	require.True(t, readers["swallowed"])
	require.Equal(t, []string{
		"synthetic.go:syntheticReader.flattened flattened read(err) -> errSynthetic (line 29)",
		"synthetic.go:syntheticReader.swallowed swallowed read(err) -> nil (line 21)",
	}, got)
}

// Negative control of the loop pattern: an error dropped with continue
// before a sentinel return is reported; a recorded error is not.
func TestQualR57HelperReadLoopDropNegativeControl(t *testing.T) {
	const synthetic = `package drwa

import (
	"errors"

	"github.com/multiversx/mx-chain-go/state"
)

var errSynthetic = errors.New("synthetic")

type syntheticReader struct{ account state.UserAccountHandler }

func (s *syntheticReader) read(key []byte) ([]byte, error) {
	v, _, err := s.account.RetrieveValue(key)
	return v, err
}

func (s *syntheticReader) dropped(keys [][]byte) ([]byte, error) {
	for _, key := range keys {
		v, err := s.read(key)
		if err != nil || len(v) == 0 {
			continue
		}
		return v, nil
	}
	return nil, errSynthetic
}

func (s *syntheticReader) implicit(keys [][]byte) ([]byte, error) {
	for _, key := range keys {
		v, err := s.read(key)
		if err == nil {
			return v, nil
		}
	}
	return nil, errSynthetic
}

func (s *syntheticReader) recorded(keys [][]byte) ([]byte, error) {
	var worst error
	for _, key := range keys {
		v, err := s.read(key)
		if err != nil {
			worst = err
			continue
		}
		return v, nil
	}
	if worst != nil {
		return nil, worst
	}
	return nil, errSynthetic
}
`
	got, _ := laneR57HelperViolationsIn(t, []string{"synthetic.go"}, map[string]string{"synthetic.go": synthetic})
	require.Equal(t, []string{
		"synthetic.go:syntheticReader.dropped dropped-continue read(err) (line 21)",
		"synthetic.go:syntheticReader.implicit dropped-continue read(err) (line 31)",
		// The swallowed judgement sees the err == nil branch as well; real
		// sites of that shape are allow-listed with their reason.
		"synthetic.go:syntheticReader.implicit swallowed read(err) -> nil (line 33)",
	}, got)
}

// Negative control of the inline and discard patterns: a read error only
// compared with nil (in a condition, an assignment or a returned bool), a
// discarded read error (blank, statement) are reported; a kept one is not.
func TestQualR57HelperReadInlineAndDiscardNegativeControl(t *testing.T) {
	const synthetic = `package drwa

import (
	"errors"

	"github.com/multiversx/mx-chain-go/state"
)

var errSynthetic = errors.New("synthetic")

type syntheticReader struct{ account state.UserAccountHandler }

func (s *syntheticReader) read(key []byte) ([]byte, error) {
	v, _, err := s.account.RetrieveValue(key)
	return v, err
}

func (s *syntheticReader) check(key []byte) error {
	_, err := s.read(key)
	return err
}

func (s *syntheticReader) inlineCondition(key []byte) error {
	if s.check(key) != nil {
		return errSynthetic
	}
	return nil
}

func (s *syntheticReader) inlineAssignment(key []byte) bool {
	ok := s.check(key) == nil
	return ok
}

func (s *syntheticReader) crossFunction(key []byte) bool {
	return s.check(key) == nil
}

func (s *syntheticReader) blank(key []byte) []byte {
	v, _ := s.read(key)
	return v
}

func (s *syntheticReader) statement(key []byte) {
	s.check(key)
}

func (s *syntheticReader) kept(key []byte) error {
	if err := s.check(key); err != nil {
		return keepNodeLocalFault(err, errSynthetic)
	}
	return nil
}

func keepNodeLocalFault(cause, refusal error) error { return refusal }
`
	got, _ := laneR57HelperViolationsIn(t, []string{"synthetic.go"}, map[string]string{"synthetic.go": synthetic})
	require.Equal(t, []string{
		"synthetic.go:syntheticReader.blank discarded read() (line 40)",
		"synthetic.go:syntheticReader.crossFunction inline-dropped check() (line 36)",
		"synthetic.go:syntheticReader.inlineAssignment inline-dropped check() (line 31)",
		"synthetic.go:syntheticReader.inlineCondition inline-dropped check() (line 24)",
		"synthetic.go:syntheticReader.statement discarded check() (line 45)",
	}, got)
}
