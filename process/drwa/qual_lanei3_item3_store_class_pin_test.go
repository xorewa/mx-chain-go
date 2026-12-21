package drwa

import (
	"fmt"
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

// Lane I item 3 (Y02 High 1): construction invariant of vm.ClassOfDRWAError.
// The classifier maps a cause without a recognized marker to the
// deterministic class (vm/drwaErrorClass.go). That default is sound only if
// every store error of this node reaches a mapping site already classified.
// This pin enforces it at every call of a store callee in the DRWA-owned
// production files whose error result is checked:
//
//   - storer family (laneI3StoreRawCalls: storage units, this node's own DRWA
//     stores, cursors, spills and retained records): an I/O error, a miss or
//     a closed store carries no positive store evidence, so the error must be
//     passed to a node-local or pending creator (laneI3StoreLocalCreators) at
//     the site. Raw propagation, a replacement by a content sentinel or a
//     swallowed error is allowed only in a function of laneI3StoreAllowed,
//     each with its reason.
//   - trie and accounts family (laneI3StoreTrieCalls): every storage read of
//     the upstream trie is wrapped as a missing trie node
//     (trie/node.go getNodeFromDBAndDecode), positive store evidence that the
//     classifier recognizes through any %w or errors.Join wrapping. The error
//     may be propagated or classified (laneI3StoreClassifiers), but never
//     replaced by a content sentinel or swallowed: that drops the evidence.
//
// A check is a condition that compares the error with nil (`err != nil`,
// alone or joined with ||). A condition that selects one cause
// (errors.Is(err, X)) is the site's explicit decision for that cause and is
// judged only for the storer family.
var laneI3StoreTrieCalls = map[string]bool{
	"RetrieveValue": true, "SaveKeyValue": true, "SaveAccount": true, "GetExistingAccount": true, "LoadAccount": true,
	"GetAccountFromBytes": true, "Recreate": true, "GetTrie": true, "RootHash": true, "Commit": true,
	"TrieGet": true,
}

var laneI3StoreRawCalls = map[string]bool{
	// StorageService / Storer
	"GetStorer": true, "Get": true, "GetFromEpoch": true, "SearchFirst": true, "Has": true,
	"Put": true, "PutInEpoch": true, "Remove": true, "Delete": true, "Iterate": true, "Close": true,
	// this node's retained history, cursors and spills
	"RetainedMetaHeader": true, "readCanonicalStoredHeader": true, "readStoredHeader": true,
	"loadShardHistoryCursor": true, "readShardPending": true, "readCursor": true, "readSpill": true,
}

// laneI3StoreLocalCreators make a node-local or pending class; the last two
// are the classifying helpers of the selected-meta history and the carried
// spill (each is a vm.DRWALocalRecordFault of its kind with the cause kept).
var laneI3StoreLocalCreators = map[string]bool{
	"DRWALocalRecordFault": true, "DRWAConfigFault": true, "DRWAContextChanged": true, "DRWAWorkPending": true,
	"NativeWorkPending": true, "nativeWorkPending": true, "selectedMetaLocalRecord": true, "initialCarriedSpillFault": true,
	"registrationAckWriterRecordFault": true, "registrationApplicationWriterReadFault": true,
}

// laneI3StoreClassifiers propagate positive store evidence with its class.
var laneI3StoreClassifiers = map[string]bool{
	"DRWAStoreFault": true, "DRWAKeepClass": true, "DRWAMarkNodeLocal": true, "keepNodeLocalFault": true,
}

var laneI3StoreFiles = []string{
	"*.go",
	"../../factory/processing/drwa*.go",
	"../../process/smartContract/processorV2/drwa*.go",
	"../../vm/systemSmartContracts/drwa*.go",
	"../../vm/drwa*.go",
	"../../process/block/drwaFinalityImport.go",
}

func TestQualLaneI3Item3StoreErrorsClassifiedBeforeMapping(t *testing.T) {
	got := laneI3StoreViolations(t)
	var open []string
	for _, v := range got {
		fn := v[:strings.Index(v, " ")]
		if _, ok := laneI3StoreAllowed[fn]; !ok {
			open = append(open, v)
		}
	}
	require.Empty(t, open, "a store error reaches a mapping site unclassified: classify it at source (vm creator) or allow-list the function with its reason")
	// The sites of each allow-listed function are exact.
	sites := map[string][]string{}
	for _, v := range got {
		f := strings.Fields(v)
		sites[f[0]] = append(sites[f[0]], f[1]+" "+f[2])
	}
	for fn := range sites {
		sort.Strings(sites[fn])
	}
	require.Equal(t, laneI3StoreAllowedSites, sites, "a site changed in an allow-listed function")
	for fn := range laneI3StoreAllowedSites {
		require.Contains(t, laneI3StoreAllowed, fn, "every listed site has its reason")
	}
	// Every allow-listed function still has a site: the list is exact.
	seen := map[string]bool{}
	for _, v := range got {
		seen[v[:strings.Index(v, " ")]] = true
	}
	var stale []string
	for fn := range laneI3StoreAllowed {
		if !seen[fn] {
			stale = append(stale, fn)
		}
	}
	sort.Strings(stale)
	require.Empty(t, stale, "allow-listed function without a remaining site")
}

func laneI3StoreViolations(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	var files []string
	for _, pattern := range laneI3StoreFiles {
		matches, err := filepath.Glob(pattern)
		require.NoError(t, err)
		require.NotEmpty(t, matches, pattern)
		for _, m := range matches {
			if !strings.HasSuffix(m, "_test.go") {
				files = append(files, m)
			}
		}
	}
	var out []string
	for _, path := range files {
		file, err := parser.ParseFile(fset, path, nil, 0)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := filepath.Base(path) + ":" + laneI3FuncName(fd)
			bodies := []struct {
				name string
				body *ast.BlockStmt
			}{{name, fd.Body}}
			n := 0
			ast.Inspect(fd.Body, func(x ast.Node) bool {
				if lit, ok := x.(*ast.FuncLit); ok {
					n++
					bodies = append(bodies, struct {
						name string
						body *ast.BlockStmt
					}{fmt.Sprintf("%s.func%d", name, n), lit.Body})
				}
				return true
			})
			for _, b := range bodies {
				out = append(out, laneI3StoreScan(t, fset, b.name, b.body)...)
			}
		}
	}
	sort.Strings(out)
	return out
}

func laneI3FuncName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) != 1 {
		return fd.Name.Name
	}
	recv := fd.Recv.List[0].Type
	if star, ok := recv.(*ast.StarExpr); ok {
		recv = star.X
	}
	if index, ok := recv.(*ast.IndexExpr); ok {
		recv = index.X
	}
	if id, ok := recv.(*ast.Ident); ok {
		return id.Name + "." + fd.Name.Name
	}
	return fd.Name.Name
}

// laneI3Walk inspects n without entering a nested function literal.
func laneI3Walk(n ast.Node, f func(ast.Node) bool) {
	ast.Inspect(n, func(x ast.Node) bool {
		if _, ok := x.(*ast.FuncLit); ok && x != n {
			return false
		}
		return f(x)
	})
}

func laneI3Mentions(n ast.Node, v string) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		if id, ok := x.(*ast.Ident); ok && id.Name == v {
			found = true
		}
		return !found
	})
	return found
}

// laneI3CallsWith reports a call of one of names with v in its arguments.
func laneI3CallsWith(n ast.Node, v string, names map[string]bool) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		call, ok := x.(*ast.CallExpr)
		if ok && names[laneI2CalleeName(call)] {
			for _, arg := range call.Args {
				if laneI3Mentions(arg, v) {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

// laneI3Calls reports a call of one of names anywhere in n.
func laneI3Calls(n ast.Node, names map[string]bool) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		if call, ok := x.(*ast.CallExpr); ok && names[laneI2CalleeName(call)] {
			found = true
		}
		return !found
	})
	return found
}

// laneI3NilCheck reports a condition comparing v with nil.
func laneI3NilCheck(cond ast.Expr, v string) bool {
	found := false
	ast.Inspect(cond, func(x ast.Node) bool {
		b, ok := x.(*ast.BinaryExpr)
		if ok && (b.Op == token.NEQ || b.Op == token.EQL) {
			id, isID := b.X.(*ast.Ident)
			nilID, isNil := b.Y.(*ast.Ident)
			if isID && isNil && id.Name == v && nilID.Name == "nil" {
				found = true
			}
		}
		return !found
	})
	return found
}

// laneI3FunctionContainer reports a Get on a built-in function container
// (vmcommon.BuiltInFunctionContainer: an in-memory map of this node's
// installed functions, wired at construction), not a store.
func laneI3FunctionContainer(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	var name string
	switch x := sel.X.(type) {
	case *ast.Ident:
		name = x.Name
	case *ast.SelectorExpr:
		name = x.Sel.Name
	case *ast.CallExpr:
		name = laneI2CalleeName(x)
	}
	lower := strings.ToLower(name)
	return strings.Contains(lower, "builtin") || strings.Contains(lower, "container")
}

// laneI3Reassigns reports an if statement's own init that assigns v: its
// condition then reads that value, not the store call's.
func laneI3Reassigns(init ast.Stmt, v string) bool {
	a, ok := init.(*ast.AssignStmt)
	if !ok {
		return false
	}
	for _, l := range a.Lhs {
		if id, ok := l.(*ast.Ident); ok && id.Name == v {
			return true
		}
	}
	return false
}

type laneI3StoreCall struct {
	pos, end token.Pos
	v, call  string
	ifStmt   *ast.IfStmt
	raw      bool
}

func laneI3StoreScan(t *testing.T, fset *token.FileSet, name string, body *ast.BlockStmt) []string {
	return laneI3StoreScanWith(t, fset, name, body, func(call *ast.CallExpr) (bool, bool) {
		callee := laneI2CalleeName(call)
		return laneI3StoreRawCalls[callee], laneI3StoreTrieCalls[callee]
	})
}

// laneI3StoreScanWith is the scan with the given family of each call: a
// storer (raw) or an evidence-carrying trie or helper read.
func laneI3StoreScanWith(t *testing.T, fset *token.FileSet, name string, body *ast.BlockStmt, family func(*ast.CallExpr) (raw, trie bool)) []string {
	var calls []laneI3StoreCall
	assigned := map[string][]token.Pos{}
	record := func(a *ast.AssignStmt, end token.Pos, owner *ast.IfStmt) {
		if len(a.Rhs) != 1 {
			return
		}
		call, ok := a.Rhs[0].(*ast.CallExpr)
		if !ok {
			return
		}
		callee := laneI2CalleeName(call)
		isRaw, isTrie := family(call)
		if !isRaw && !isTrie {
			return
		}
		if callee == "Get" && laneI3FunctionContainer(call) {
			return
		}
		if callee == "Get" && len(a.Lhs) == 3 {
			// common.Trie Get (value, depth, error): the trie family.
			callee = "TrieGet"
			isRaw, isTrie = laneI3StoreRawCalls[callee], laneI3StoreTrieCalls[callee]
		}
		if id, ok := a.Lhs[len(a.Lhs)-1].(*ast.Ident); ok && id.Name != "_" {
			calls = append(calls, laneI3StoreCall{pos: a.Pos(), end: end, v: id.Name, call: callee, ifStmt: owner, raw: isRaw})
		}
	}
	laneI3Walk(body, func(x ast.Node) bool {
		switch s := x.(type) {
		case *ast.AssignStmt:
			for _, l := range s.Lhs {
				if id, ok := l.(*ast.Ident); ok {
					assigned[id.Name] = append(assigned[id.Name], s.Pos())
				}
			}
		case *ast.IfStmt:
			if a, ok := s.Init.(*ast.AssignStmt); ok {
				record(a, s.End(), s)
			}
		}
		return true
	})
	laneI3Walk(body, func(x ast.Node) bool {
		if s, ok := x.(*ast.AssignStmt); ok {
			record(s, 0, nil)
		}
		return true
	})
	var out []string
	// A storer call returned directly hands its raw error to the caller.
	laneI3Walk(body, func(x ast.Node) bool {
		ret, ok := x.(*ast.ReturnStmt)
		if !ok || len(ret.Results) == 0 {
			return true
		}
		call, ok := ret.Results[len(ret.Results)-1].(*ast.CallExpr)
		if !ok {
			return true
		}
		if isRaw, _ := family(call); isRaw && !(laneI2CalleeName(call) == "Get" && laneI3FunctionContainer(call)) {
			out = append(out, fmt.Sprintf("%s raw %s(direct) -> returned (line %d)", name, laneI2CalleeName(call), fset.Position(ret.Pos()).Line))
		}
		return true
	})
	seenCall := map[token.Pos]bool{}
	for _, c := range calls {
		if seenCall[c.pos] {
			continue
		}
		seenCall[c.pos] = true
		end := c.end
		if end == 0 {
			end = body.End()
			for _, p := range assigned[c.v] {
				if p > c.pos && p < end {
					end = p
				}
			}
		}
		raw := c.raw
		judged := map[token.Pos]bool{}
		judge := func(ret *ast.ReturnStmt, inCheck, specific bool) {
			if judged[ret.Pos()] || len(ret.Results) == 0 {
				return
			}
			judged[ret.Pos()] = true
			last := ret.Results[len(ret.Results)-1]
			var b strings.Builder
			require.NoError(t, printer.Fprint(&b, fset, last))
			text := strings.Join(strings.Fields(b.String()), " ")
			mentions := laneI3Mentions(last, c.v)
			if !inCheck && !mentions {
				return
			}
			kind := ""
			switch {
			case laneI3CallsWith(last, c.v, laneI3StoreLocalCreators):
			case laneI3Calls(last, laneI3StoreLocalCreators) && (mentions || !inCheck):
				// a node-local creator joined with the cause
			case laneI3Calls(last, laneI3StoreLocalCreators):
				kind = "creator-without-cause"
			case !raw && laneI3CallsWith(last, c.v, laneI3StoreClassifiers):
			case !raw && mentions:
				// trie evidence propagated
			case raw && mentions:
				kind = "raw"
			case specific && (text == "nil" || text == "false"):
				// the site's explicit decision for one cause (a record not
				// held is absent: an optional progress record of this node)
			case text == "nil" || text == "false" || text == "true":
				kind = "swallowed"
			default:
				kind = "flattened"
			}
			if kind != "" {
				out = append(out, fmt.Sprintf("%s %s %s(%s) -> %s (line %d)", name, kind, c.call, c.v, text, fset.Position(ret.Pos()).Line))
			}
		}
		laneI3Walk(body, func(x ast.Node) bool {
			if x == nil || (x.Pos() < c.pos && x != c.ifStmt) || x.Pos() >= end {
				return true
			}
			switch s := x.(type) {
			case *ast.IfStmt:
				if s.Cond == nil || !laneI3Mentions(s.Cond, c.v) || (s != c.ifStmt && laneI3Reassigns(s.Init, c.v)) {
					return true
				}
				check := laneI3NilCheck(s.Cond, c.v)
				if !check && !raw {
					return true
				}
				laneI3Walk(s.Body, func(y ast.Node) bool {
					if inner, ok := y.(*ast.IfStmt); ok && inner != s && inner.Cond != nil &&
						laneI3Mentions(inner.Cond, c.v) && !laneI3NilCheck(inner.Cond, c.v) {
						// A nested branch on one cause is judged as its own
						// condition.
						return false
					}
					if ret, ok := y.(*ast.ReturnStmt); ok {
						judge(ret, true, !check)
					}
					return true
				})
			case *ast.ReturnStmt:
				judge(s, false, false)
			}
			return true
		})
	}
	return out
}

// laneI3StoreAllowed: functions whose remaining store-error sites are
// classified by every caller, or never reach a mapping site, with the
// reason (lane I item 3 evidence ITEM3_CLASS_DEFAULT_ARGUMENT.md).
var laneI3StoreAllowed = map[string]string{
	// Construction and startup.
	"drwaFinalityEvidenceRetention.go:newDRWAFinalityEvidenceRetention":                                   "C: " + laneI3Construction + " (drwaFinalityEvidenceRetentionInstall.go:87)",
	"drwaNativeWindowInstall.go:drwaFinalityEvidence.installNativeWindow":                                 "C: " + laneI3Construction + " (drwaFinalityImport.go:487)",
	"drwaNativeWindowInstall.go:drwaFinalityEvidenceRetention.commitNativeWindow":                         "C: " + laneI3Construction + " (called only by installNativeWindow, drwaNativeWindowInstall.go:166)",
	"drwaNativeWindowInstall.go:nativeWindowOwnedRetention.DestroyUnit":                                   "C: teardown of this node's history unit; the close error is the teardown result",
	"drwaNativeWindowStore.go:nativeWindowStore.load":                                                     "C: " + laneI3Construction + " (open-time load, drwaNativeWindowStore.go:129)",
	"drwaNativeWindowStore.go:nativeWindowStore.readJournal":                                              "C: restart rebuild of the pin set (loadNativeJournal at install) and the D16 startup observation",
	"drwaNetworkIdentity.go:drwaIdentityLifecycle.admitLocked":                                            "C: " + laneI3Construction + " (identity admission, drwaNetworkIdentity.go:129)",
	"drwaNetworkIdentity.go:verifyRetainedStartupCommitment":                                              "C: " + laneI3Construction + " (drwaNetworkIdentity.go:162)",
	"drwaOriginalGenerationCapture.go:processComponentsFactory.recordOriginalGenerationProvenance":        "C: " + laneI3Construction + " (processComponents.go:973)",
	"drwaOriginalGenerationPublish.go:drwaIdentityLifecycle.publishOriginalGeneration":                    "C: " + laneI3Construction + " (drwaOriginalGenerationCapture.go:129)",
	"drwaStartupCommitment.go:verifyDRWARetainedIdentityRecords":                                          "C: " + laneI3Construction + " (startup commitment check)",
	"drwaD16RetentionQualification.go:qualificationRetentionInstallation":                                 "C: D16 qualification observation at construction; nil is 'not observable'",
	"d16AccountInventory.go:D16CanonicalRegistryInventory":                                                "C: D16 startup qualification observation (drwaNetworkIdentityStartup.go:272); nil is 'not observable'",
	"d16AccountInventory.go:D16CanonicalMinimumGenesis":                                                   "C: D16 startup qualification observation (drwaNetworkIdentityStartup.go:274); nil is 'not observable'",
	"drwaRetainedProtectedCheckpoints.go:DRWAFinalityEvidenceRetention.NativeProtectedChildStartup":       "C: " + laneI3Construction + " (protected child startup)",
	"drwaRetainedProtectedCheckpoints.go:DRWAFinalityEvidenceRetention.NativeProtectedChildStartup.func1": "C: " + laneI3Construction + " (protected child startup)",
	"nativeLifecycleReceiptStorage.go:LoadNativeLifecycleReceiptEvidence":                                 "C: no production caller (only its tests)",

	// The callee or the helper classifies every store error it returns.
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.readCanonicalStoredHeader":               "H: faults.storageError classes by the caller's mode: node-local in the ACK, holder and INITIAL cursor modes (drwaNativeAcceptedHistory.go:143-149, 186-188); OPEN for the refusal, raw, D01 and INITIAL modes, which keep their earlier contracts (drwaNativeAcceptedHistory.go:102-104)",
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.readSelectedNativeHistoryWalk":           "H: readCanonicalStoredHeader in the walk's own mode (see readCanonicalStoredHeader; OPEN for the refusal and D01 modes)",
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.readSelectedNativeResult":                "H: faults.executionError in the caller's mode (see readCanonicalStoredHeader)",
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.readSelectedNativeResult.func1":          "H: the ACK walk's miss marker; compareSelectedNativeResult classes it node-local (storageError, ACK mode) and the reader's top level decides pending (registrationAckWriterMissClass)",
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.readSelectedNativeResult.func2":          "H: INITIAL mode replay fallback for a record not held; the result goes to storageError in that mode",
	"drwaRegistrationAckFinalizedHistory.go:drwaFinalityEvidence.readRegistrationFinalizedPath": "H: readCanonicalStoredHeader in the ACK mode: node-local",
	"drwaSelectedMetaResume.go:drwaFinalityEvidence.readReplayStoredHeader":                     "H: readCanonicalStoredHeader in the holder mode: node-local",
	"drwaInitialHistoryCursor.go:drwaFinalityEvidence.resumeInitialNativeHistory":               "H: readCanonicalStoredHeader in the INITIAL cursor mode: node-local (wrapped with %w)",
	"drwaInitialPendingSpill.go:drwaFinalityEvidence.readInitialNativePending":                  "H: readCanonicalStoredHeader in the INITIAL cursor mode: node-local",
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.selectedHistoryCarriedResultsSpill":      "H: InitialCarriedStore.Put classes every store fault (initialCarriedSpillFault, nativeInitialCarriedSpill.go)",
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.selectedHistoryRootSpill":                "H: InitialCarriedStore.Get/Delete class every store fault (initialCarriedSpillFault)",
	"nativeInitialShardHistory.go:initialShardMetaRootSpill":                                    "H: InitialCarriedStore.Delete classes every store fault (initialCarriedSpillFault)",
	"nativeInitialShardCursor.go:nativeInitialShardMetaReader.resume":                           "H: loadShardHistoryCursor and readShardPending class their store errors at source (creator census TestQualClaudeN2SelectedHistoryEntryWrapsNodeLocal)",
	"drwaInitialShardProgress.go:drwaFinalityEvidence.RemoveInitialShardPendingCarrier":         "H: both callers wrap it node-local (nativeInitialShardCheckpoint.go:189-190, nativeInitialShardCursor.go:347-348)",
	"drwaInitialHistoryAvailability.go:drwaFinalityEvidence.writeInitialHistoryDegraded":        "H: its callers stop the node with the joined error (drwaInitialHistoryAvailability.go:110-113)",
	"drwaNativeWindowRetention.go:drwaFinalityEvidence.recordNativeWindowFault":                 "H: the revocation error is joined into the node-local windowFault (drwaNativeWindowRetention.go)",
	"drwaSelectedMetaContext.go:selectedMetaContextHistory.trimForAuxiliary":                    "H: a record not held is absent; every other error is selectedMetaLocalRecord",
	"drwaNativeWindowStore.go:nativeWindowStore.readLocked":                                     "H: the native window read; its consumer readWindow returns DRWALocalRecordFault or the node-local failure",
	"drwaNativeWindowStore.go:nativeWindowStore.retain":                                         "H: the save path records every pin error through RecordNativeWindowFault (process/block/drwaFinalityImport.go:97-110)",
	"nativeInitialPlane.go:nativeInitialTrieStorage.Get":                                        "H: trie storage interactor; the upstream trie wraps every Get error as a missing trie node (trie/node.go:126-130)",
	"adminEffectOrigin.go:AdminEffects.Acknowledge":                                             "H: OpenEffects.Remove writes this node's state trie; its errors are trie errors, kept with errors.Join",

	"drwaNativeWindowStore.go:nativeWindowStore.Close":                                        "C: teardown of this node's history store",
	"drwaOriginalGenerationOpen_linux.go:drwaIdentityDirectory.close":                         "C: " + laneI3Construction + " (identity directory close)",
	"drwaOriginalGenerationOpen_linux.go:drwaProvenanceFile.close":                            "C: " + laneI3Construction + " (provenance file close)",
	"drwaNativeWindowStore.go:nativeWindowStore.putContinuity":                                "C: install-time continuity witness (drwaNativeWindowInstall.go:263)",
	"drwaNativeWindowStore.go:nativeWindowStore.revoke":                                       "H: recordNativeWindowFault joins it into the node-local windowFault (drwaNativeWindowRetention.go:482)",
	"drwaInitialShardProgress.go:drwaFinalityEvidence.ReadInitialShardHistoryCheckpoint":      "H: the one caller treats a miss as absent and classes every other error (nativeInitialShardCheckpoint.go:81)",
	"drwaInitialShardProgress.go:drwaFinalityEvidence.ReadInitialShardHistoryCursor":          "H: the one caller treats a miss as absent and classes every other error (nativeInitialShardCursor.go:99)",
	"drwaInitialShardProgress.go:drwaFinalityEvidence.ReadInitialShardPendingCarrier":         "H: the one caller treats a miss as absent and classes every other error (nativeInitialShardCursor.go:175)",
	"drwaInitialShardProgress.go:drwaFinalityEvidence.WriteInitialShardHistoryCheckpoint":     "H: the caller wraps it node-local (nativeInitialShardCheckpoint.go:116)",
	"drwaInitialShardProgress.go:drwaFinalityEvidence.WriteInitialShardHistoryCursor":         "H: the caller wraps it node-local (nativeInitialShardCursor.go:139)",
	"drwaInitialShardProgress.go:drwaFinalityEvidence.WriteInitialShardPendingCarrier":        "H: the caller wraps it node-local (nativeInitialShardCursor.go:388)",
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.canonicalStoredHeader":                 "H: readCanonicalStoredHeader in the refusal mode (OPEN, see readCanonicalStoredHeader)",
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.canonicalStoredHeaderPreservingErrors": "H: readCanonicalStoredHeader in the raw mode (OPEN, see readCanonicalStoredHeader)",
	"valueEffectCompletion.go:valueEffectCompletion.complete.func1":                           "H: OpenEffects.Remove writes this node's state trie; its errors are trie errors",
	"convergenceCanonicalHost.go:convergenceProofCache.GetFromCurrentEpoch":                   "P: in-memory proof node cache read by the trie",
	"nativeRecipientHeldTrie.go:recipientHeldTrie.GetFromCurrentEpoch":                        "P: in-memory held-record node set read by the trie",
	"resultAccountAbsence.go:resultWitnessStorage.GetFromCurrentEpoch":                        "P: witness node set read by the trie",

	// Proof tries over an in-memory node set filled in the same call
	// (convergenceProofCache, resultWitnessStorage): a missing node is the
	// content of the hash-authenticated record set, the same on every node
	// holding those records, not a read of this node's store.
	"resultAccountReader.go:ResultAccountReader.readAccountItem":                                     "P: witness proof trie",
	"resultAccountReader.go:ResultAccountReader.cacheProof":                                          "P: in-memory proof cache Put",
	"resultAccountAbsence.go:ResultAccountReader.readAbsentFrom":                                     "P: witness proof trie",
	"registrationAckShardApplication.go:registrationAckShardApplication.verifyApplicationRoot":       "P: proof trie over the held records (convergenceProofCache, registrationAckShardApplication.go:618)",
	"registrationAckSourceRetention.go:readRegistrationProofPath":                                    "P: proof trie over the held records",
	"registrationAckSourceRetention.go:RegistrationAckWitnessService.readRetainedRegistrationSource": "P: in-memory proof cache Put of the held records",

	// Setup verifier at the live root.
	"setupNativeAdminInventory.go:NativeSetupAdminInventory.Verify":     "S: reads the trie at the accounts' live root from storage; a root with uncommitted changes has nodes not in storage, the 'state not established' refusal (qual_f4_preseal_fence_test.go 'dirty')",
	"setupNativeAdminInventory.go:NativeSetupAdminInventory.verifyLeaf": "S: as Verify",

	"drwaFinalityEvidenceRetention.go:drwaFinalityEvidenceRetention.persist":    "H: p.failure is the node-local DRWALocalRecordFault built from the write error on the line above",
	"drwaFinalityEvidenceRetentionInstall.go:openDRWAFinalityEvidenceRetention": "C: " + laneI3Construction + " (drwaFinalityEvidenceRetentionInstall.go:30)",

	// Lane I item 3 (Y02 High 1, the eight former OPEN sites): each store
	// error other than a miss is classified at the site; the remaining raw
	// site of each function is the miss, decided by the consumer, which each
	// reason names with a real-caller test.
	"drwaFinalityImport.go:drwaFinalityEvidence.executionResult":  "H: an I/O error is DRWALocalRecordFault and the unit lookups DRWAConfigFault (drwaFinalityImport.go nativeSourceReadFault); a miss is raw for the consumer: block import fails the block whatever the class (process/block/drwaFinalityImport.go beginDRWAFinalityImport), the ACK observer classes it against its writer publication (registrationAckWriterRecordFault); TestQualLaneI3Item3SourceReaderClasses",
	"drwaFinalityImport.go:drwaFinalityEvidence.Proof":            "H: an I/O error or an undecodable stored proof is DRWALocalRecordFault (nativeSourceReadFault); a miss is raw for the consumer: the executing block's metablock references are node-local (nativeRecipientOriginal.go recipientMetaChain, TestQualLaneI3Item3RegistryDeltaReferenceReadNodeLocal), block import fails the block; TestQualLaneI3Item3SourceReaderClasses",
	"nativeSCRPayloads.go:ResultAccountReader.readNativePayloads": "H: an I/O error is DRWALocalRecordFault; a miss of a caller-supplied hash is raw for the consumer. No production caller reaches it (readStoredNativeMetaSCRObservation, ReadNativeTransactionPayloads and readProducerNativeTransactionProjection have none: TestQualLaneI3Item3NativePayloadReadersHaveNoProductCaller)",
	"drwaRegistration.go:drwaRegistrationEI.GetStorage":           "H: the system VM environment GetStorage has no error result (upstream interface shape); the failed read is kept as DRWALocalRecordFault in readErr, which every DRWA caller checks before it uses a value (drwaRegistration.go registerDRWATokenLocked, drwaBootstrapCancellation.go), and the registration journal turns any failure into ExecutionFailed with vm.DRWAContextChanged (registrationCandidate.go WithDRWANativeCall); TestDRWARegistrationEI_GetStorage",
}

// laneI3StoreAllowedSites is the exact remaining site list of each
// allow-listed function ("kind callee(error variable)"): a new violation
// in an allow-listed function fails the pin as well.
var laneI3StoreAllowedSites = map[string][]string{
	"adminEffectOrigin.go:AdminEffects.Acknowledge":                                                       {"raw Remove(err)"},
	"convergenceCanonicalHost.go:convergenceProofCache.GetFromCurrentEpoch":                               {"raw Get(direct)"},
	"d16AccountInventory.go:D16CanonicalMinimumGenesis":                                                   {"swallowed RootHash(err)", "swallowed RootHash(err)"},
	"d16AccountInventory.go:D16CanonicalRegistryInventory":                                                {"swallowed RootHash(err)", "swallowed RootHash(err)"},
	"drwaD16RetentionQualification.go:qualificationRetentionInstallation":                                 {"swallowed Get(err)", "swallowed GetStorer(err)"},
	"drwaFinalityEvidenceRetention.go:drwaFinalityEvidenceRetention.persist":                              {"flattened Put(err)"},
	"drwaFinalityEvidenceRetention.go:newDRWAFinalityEvidenceRetention":                                   {"flattened Get(err)", "raw Get(err)"},
	"drwaFinalityEvidenceRetentionInstall.go:openDRWAFinalityEvidenceRetention":                           {"flattened GetStorer(err)"},
	"drwaFinalityImport.go:drwaFinalityEvidence.Proof":                                                    {"raw Get(err)"},
	"drwaFinalityImport.go:drwaFinalityEvidence.executionResult":                                          {"raw GetFromEpoch(err)"},
	"drwaInitialHistoryAvailability.go:drwaFinalityEvidence.writeInitialHistoryDegraded":                  {"raw Put(err)"},
	"drwaInitialHistoryCursor.go:drwaFinalityEvidence.resumeInitialNativeHistory":                         {"raw readCanonicalStoredHeader(err)"},
	"drwaInitialPendingSpill.go:drwaFinalityEvidence.readInitialNativePending":                            {"raw readCanonicalStoredHeader(err)"},
	"drwaInitialShardProgress.go:drwaFinalityEvidence.ReadInitialShardHistoryCheckpoint":                  {"raw Get(direct)"},
	"drwaInitialShardProgress.go:drwaFinalityEvidence.ReadInitialShardHistoryCursor":                      {"raw Get(direct)"},
	"drwaInitialShardProgress.go:drwaFinalityEvidence.ReadInitialShardPendingCarrier":                     {"raw Get(direct)"},
	"drwaInitialShardProgress.go:drwaFinalityEvidence.RemoveInitialShardPendingCarrier":                   {"raw Remove(err)"},
	"drwaInitialShardProgress.go:drwaFinalityEvidence.WriteInitialShardHistoryCheckpoint":                 {"raw Put(direct)"},
	"drwaInitialShardProgress.go:drwaFinalityEvidence.WriteInitialShardHistoryCursor":                     {"raw Put(direct)"},
	"drwaInitialShardProgress.go:drwaFinalityEvidence.WriteInitialShardPendingCarrier":                    {"raw Put(direct)"},
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.canonicalStoredHeader":                             {"raw readCanonicalStoredHeader(direct)"},
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.canonicalStoredHeaderPreservingErrors":             {"raw readCanonicalStoredHeader(direct)"},
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.readCanonicalStoredHeader":                         {"raw Get(err)", "raw Get(err)"},
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.readSelectedNativeHistoryWalk":                     {"raw readCanonicalStoredHeader(readErr)"},
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.readSelectedNativeResult":                          {"raw GetStorer(err)"},
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.readSelectedNativeResult.func1":                    {"raw GetFromEpoch(readErr)"},
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.readSelectedNativeResult.func2":                    {"flattened GetFromEpoch(readErr)", "raw GetFromEpoch(readErr)"},
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.selectedHistoryCarriedResultsSpill":                {"raw Put(err)"},
	"drwaNativeAcceptedHistory.go:drwaFinalityEvidence.selectedHistoryRootSpill":                          {"raw Delete(err)"},
	"drwaNativeWindowInstall.go:drwaFinalityEvidence.installNativeWindow":                                 {"raw Get(err)", "raw Put(err)"},
	"drwaNativeWindowInstall.go:drwaFinalityEvidenceRetention.commitNativeWindow":                         {"flattened Get(err)", "raw Get(err)", "raw Put(err)"},
	"drwaNativeWindowInstall.go:nativeWindowOwnedRetention.DestroyUnit":                                   {"raw Close(err)"},
	"drwaNativeWindowRetention.go:drwaFinalityEvidence.recordNativeWindowFault":                           {"swallowed Put(revokeErr)"},
	"drwaNativeWindowStore.go:nativeWindowStore.Close":                                                    {"raw Close(direct)"},
	"drwaNativeWindowStore.go:nativeWindowStore.load":                                                     {"raw Get(err)"},
	"drwaNativeWindowStore.go:nativeWindowStore.putContinuity":                                            {"raw Put(direct)"},
	"drwaNativeWindowStore.go:nativeWindowStore.readJournal":                                              {"raw Get(err)"},
	"drwaNativeWindowStore.go:nativeWindowStore.readLocked":                                               {"raw Get(err)"},
	"drwaNativeWindowStore.go:nativeWindowStore.retain":                                                   {"raw Get(err)"},
	"drwaNativeWindowStore.go:nativeWindowStore.revoke":                                                   {"raw Put(direct)"},
	"drwaNetworkIdentity.go:drwaIdentityLifecycle.admitLocked":                                            {"flattened Get(err)", "flattened Get(err)", "flattened Put(putErr)", "flattened Put(putErr)"},
	"drwaNetworkIdentity.go:verifyRetainedStartupCommitment":                                              {"raw Get(err)", "raw Get(err)"},
	"drwaOriginalGenerationCapture.go:processComponentsFactory.recordOriginalGenerationProvenance":        {"raw Get(err)", "raw Get(err)"},
	"drwaOriginalGenerationOpen_linux.go:drwaIdentityDirectory.close":                                     {"raw Close(direct)"},
	"drwaOriginalGenerationOpen_linux.go:drwaProvenanceFile.close":                                        {"raw Close(direct)"},
	"drwaOriginalGenerationPublish.go:drwaIdentityLifecycle.publishOriginalGeneration":                    {"raw Get(err)", "raw Get(err)"},
	"drwaRegistration.go:drwaRegistrationEI.GetStorage":                                                   {"swallowed GetExistingAccount(err)", "swallowed RetrieveValue(err)"},
	"drwaRegistrationAckFinalizedHistory.go:drwaFinalityEvidence.readRegistrationFinalizedPath":           {"raw readCanonicalStoredHeader(readErr)"},
	"drwaRetainedProtectedCheckpoints.go:DRWAFinalityEvidenceRetention.NativeProtectedChildStartup":       {"flattened GetStorer(err)"},
	"drwaRetainedProtectedCheckpoints.go:DRWAFinalityEvidenceRetention.NativeProtectedChildStartup.func1": {"flattened GetStorer(currentErr)"},
	"drwaSelectedMetaContext.go:selectedMetaContextHistory.trimForAuxiliary":                              {"swallowed Remove(err)"},
	"drwaSelectedMetaResume.go:drwaFinalityEvidence.readReplayStoredHeader":                               {"raw readCanonicalStoredHeader(err)"},
	"drwaStartupCommitment.go:verifyDRWARetainedIdentityRecords":                                          {"flattened Get(err)", "flattened Get(err)"},
	"nativeInitialPlane.go:nativeInitialTrieStorage.Get":                                                  {"raw Get(err)"},
	"nativeInitialShardCursor.go:nativeInitialShardMetaReader.resume":                                     {"raw loadShardHistoryCursor(loadErr)", "raw readShardPending(pendingErr)"},
	"nativeInitialShardHistory.go:initialShardMetaRootSpill":                                              {"raw Delete(err)"},
	"nativeLifecycleReceiptStorage.go:LoadNativeLifecycleReceiptEvidence":                                 {"raw GetFromEpoch(err)", "raw GetFromEpoch(err)", "raw GetStorer(err)"},
	"nativeRecipientHeldTrie.go:recipientHeldTrie.GetFromCurrentEpoch":                                    {"raw Get(direct)"},
	"nativeSCRPayloads.go:ResultAccountReader.readNativePayloads":                                         {"raw GetFromEpoch(err)", "raw GetFromEpoch(err)"},
	"registrationAckShardApplication.go:registrationAckShardApplication.verifyApplicationRoot":            {"flattened Recreate(err)", "flattened Recreate(err)", "raw Put(err)"},
	"registrationAckSourceRetention.go:RegistrationAckWitnessService.readRetainedRegistrationSource":      {"raw Put(err)"},
	"registrationAckSourceRetention.go:readRegistrationProofPath":                                         {"flattened Recreate(err)", "flattened Recreate(err)"},
	"resultAccountAbsence.go:ResultAccountReader.readAbsentFrom":                                          {"flattened Recreate(err)", "flattened Recreate(err)", "flattened RetrieveValue(err)", "flattened TrieGet(err)"},
	"resultAccountAbsence.go:resultWitnessStorage.GetFromCurrentEpoch":                                    {"raw Get(direct)"},
	"resultAccountReader.go:ResultAccountReader.cacheProof":                                               {"raw Put(err)"},
	"resultAccountReader.go:ResultAccountReader.readAccountItem":                                          {"flattened RetrieveValue(err)", "flattened TrieGet(err)"},
	"setupNativeAdminInventory.go:NativeSetupAdminInventory.Verify":                                       {"flattened GetTrie(err)", "flattened RetrieveValue(err)", "flattened RootHash(err)", "flattened RootHash(err)", "flattened RootHash(err)"},
	"setupNativeAdminInventory.go:NativeSetupAdminInventory.verifyLeaf":                                   {"flattened GetExistingAccount(err)", "flattened RetrieveValue(err)"},
	"valueEffectCompletion.go:valueEffectCompletion.complete.func1":                                       {"raw Remove(direct)"},
}

const laneI3Construction = "construction or startup only: the error aborts component creation or node start; no mapping site reads it"
