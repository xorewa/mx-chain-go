package drwa

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Lane I item 3 (Y02 High 1): the pool reads of the DRWA-owned production
// files (laneI3StoreFiles) are classified at source. A data pool is this
// node's in-memory cache (dataRetriever.PoolsHolder), never a fact of the
// committed chain: whether it holds a hash-bound member of the executing
// block depends on this node's timing and eviction. A pool miss must never
// be joined into a content refusal. The presence result of every pool read
// (the ok of a Peek or SearchFirstData, the err of a GetProof or header
// read, the nil of a ShardDataStore) must be checked in its own if
// statement, and every return of that if must call a creator of the
// pending or node-local class (laneI3PoolCreators). A function that does
// otherwise is allow-listed with its reason (laneI3PoolAllowed), and its
// exact sites are pinned (laneI3PoolAllowedSites).
//
// Pool handlers are recognized syntactically, within one function: a
// variable assigned from a pools-holder getter (laneI3PoolGetters) or a
// ShardDataStore call, a field named pool, proofs or headers, or the getter
// call itself.
var laneI3PoolGetters = map[string]bool{
	"MiniBlocks": true, "Transactions": true, "UnsignedTransactions": true, "RewardTransactions": true,
	"TrieNodes": true, "Headers": true, "Proofs": true, "ShardDataStore": true, "ValidatorsInfo": true,
}

var laneI3PoolFields = map[string]bool{"pool": true, "proofs": true, "headers": true}

var laneI3PoolReads = map[string]bool{
	"Peek": true, "Get": true, "SearchFirstData": true, "GetProof": true, "GetHeaderByHash": true,
	"GetHeadersByNonceAndShardId": true, "Has": true, "ShardDataStore": true,
}

var laneI3PoolCreators = func() map[string]bool {
	out := map[string]bool{"recipientPoolMiss": true, "recipientPoolFault": true, "recipientPoolUnwired": true}
	for name := range laneI3StoreLocalCreators {
		out[name] = true
	}
	return out
}()

// laneI3PoolAllowed: each reason names the consumer that keeps the class.
var laneI3PoolAllowed = map[string]string{
	"nativeRecipientHeldTrie.go:recipientHeldTrie.Get": "the held-trie storage manager of readRecipientFreshSourceItemFromHeldTrieLocked: a miss of " +
		"the intercepted trie-node pool returns ErrInvalidAccountWitness into the upstream trie, whose only DRWA consumer " +
		"(readRecipientDirectFTItemsFromHeldTrie <- directHolderNativeOwner.go authenticateDestinationOriginal) maps every " +
		"error to vm.DRWALocalRecordFault (the readRecipientDirectFTItemsFromHeldTrie error branch): node-local, never public",
	"drwaFinalityImport.go:drwaFinalityEvidence.Proof": "a proofs-pool miss is not returned: the read falls back to this " +
		"node's ProofsUnit, whose error is classed at source (nativeSourceReadFault; TestQualLaneI3Item3SourceReaderClasses)",
}

var laneI3PoolAllowedSites = map[string][]string{
	"drwaFinalityImport.go:drwaFinalityEvidence.Proof": {"flattened GetProof(err)"},
	"nativeRecipientHeldTrie.go:recipientHeldTrie.Get": {"flattened Peek(ok)"},
}

func TestQualLaneI3Item3PoolReadsClassifiedAtSource(t *testing.T) {
	got := laneI3PoolViolations(t)
	sites := map[string][]string{}
	for _, v := range got {
		f := strings.Fields(v)
		require.Contains(t, laneI3PoolAllowed, f[0], "a pool read is not classified at source: %s", v)
		sites[f[0]] = append(sites[f[0]], f[1]+" "+f[2])
	}
	for fn := range sites {
		sort.Strings(sites[fn])
	}
	require.Equal(t, laneI3PoolAllowedSites, sites, "the allow-listed pool sites are exact")
	for fn := range laneI3PoolAllowed {
		require.Contains(t, sites, fn, "allow-listed function without a remaining site")
	}
	// The measured census: the classified recipient pool reads stay seen.
	require.Equal(t, map[string]int{
		"nativeRecipientOriginal.go:FinalityImport.recipientNativeMemberBytes": 2,
		"nativeRecipientOriginal.go:FinalityImport.recipientNativeMiniBlock":   1,
		"nativeRecipientOriginal.go:FinalityImport.recipientOriginalBytes":     2,
	}, laneI3PoolClassified(t), "the classified pool reads are measured")
}

func laneI3PoolFilesParsed(t *testing.T) (*token.FileSet, map[string]*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	out := map[string]*ast.File{}
	for _, pattern := range laneI3StoreFiles {
		matches, err := filepath.Glob(pattern)
		require.NoError(t, err)
		require.NotEmpty(t, matches, pattern)
		for _, m := range matches {
			if strings.HasSuffix(m, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, m, nil, 0)
			require.NoError(t, err)
			out[m] = file
		}
	}
	return fset, out
}

func laneI3PoolViolations(t *testing.T) []string {
	_, files := laneI3PoolFilesParsed(t)
	var out []string
	for path, file := range files {
		out = append(out, laneI3PoolScanFile(filepath.Base(path), file, false)...)
	}
	sort.Strings(out)
	return out
}

func laneI3PoolClassified(t *testing.T) map[string]int {
	_, files := laneI3PoolFilesParsed(t)
	out := map[string]int{}
	for path, file := range files {
		for _, v := range laneI3PoolScanFile(filepath.Base(path), file, true) {
			out[strings.Fields(v)[0]]++
		}
	}
	return out
}

// laneI3PoolScanFile returns the violations of file, or with classified the
// classified sites.
func laneI3PoolScanFile(base string, file *ast.File, classified bool) []string {
	var out []string
	for _, decl := range file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		name := base + ":" + laneI3FuncName(fd)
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
			out = append(out, laneI3PoolScan(b.name, b.body, classified)...)
		}
	}
	return out
}

func laneI3PoolReceiver(x ast.Expr, vars map[string]bool) bool {
	switch r := x.(type) {
	case *ast.Ident:
		return vars[r.Name]
	case *ast.SelectorExpr:
		return laneI3PoolFields[r.Sel.Name]
	case *ast.CallExpr:
		return laneI3PoolGetters[laneI2CalleeName(r)]
	}
	return false
}

// laneI3PoolScan judges each pool read of body (nested function literals are
// scanned as their own bodies).
func laneI3PoolScan(name string, body *ast.BlockStmt, classified bool) []string {
	vars := map[string]bool{}
	var out []string
	var blocks []*ast.BlockStmt
	laneI3Walk(body, func(x ast.Node) bool {
		if b, ok := x.(*ast.BlockStmt); ok {
			blocks = append(blocks, b)
		}
		return true
	})
	for _, block := range blocks {
		for i, stmt := range block.List {
			assign, ok := stmt.(*ast.AssignStmt)
			if !ok || len(assign.Rhs) != 1 {
				continue
			}
			call, ok := assign.Rhs[0].(*ast.CallExpr)
			if !ok {
				continue
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				continue
			}
			method := sel.Sel.Name
			if laneI3PoolGetters[method] && method != "ShardDataStore" {
				if id, ok := assign.Lhs[0].(*ast.Ident); ok && len(assign.Lhs) == 1 {
					vars[id.Name] = true
				}
				continue
			}
			if !laneI3PoolReads[method] || !laneI3PoolReceiver(sel.X, vars) {
				continue
			}
			presence, ok := assign.Lhs[len(assign.Lhs)-1].(*ast.Ident)
			if !ok {
				continue
			}
			if method == "ShardDataStore" {
				vars[presence.Name] = true
			}
			site := method + "(" + presence.Name + ")"
			if presence.Name == "_" {
				out = laneI3PoolAppend(out, classified, false, name+" unchecked "+site)
				continue
			}
			var check *ast.IfStmt
			for _, next := range block.List[i+1:] {
				if s, ok := next.(*ast.IfStmt); ok && laneI3Mentions(s.Cond, presence.Name) {
					check = s
					break
				}
			}
			switch {
			case check == nil:
				out = laneI3PoolAppend(out, classified, false, name+" unchecked "+site)
			case laneI3PoolJoined(check.Cond):
				out = laneI3PoolAppend(out, classified, false, name+" flattened "+site)
			case !laneI3PoolReturnsCreator(check.Body):
				out = laneI3PoolAppend(out, classified, false, name+" unclassified "+site)
			default:
				out = laneI3PoolAppend(out, classified, true, name+" classified "+site)
			}
		}
	}
	return out
}

func laneI3PoolAppend(out []string, wantClassified, isClassified bool, v string) []string {
	if wantClassified == isClassified {
		return append(out, v)
	}
	return out
}

// laneI3PoolJoined reports a presence condition joined with another term.
func laneI3PoolJoined(cond ast.Expr) bool {
	for {
		p, isParen := cond.(*ast.ParenExpr)
		if !isParen {
			break
		}
		cond = p.X
	}
	b, ok := cond.(*ast.BinaryExpr)
	return ok && (b.Op == token.LOR || b.Op == token.LAND)
}

// laneI3PoolReturnsCreator: the if body returns, and every return's error
// result calls a pending or node-local creator.
func laneI3PoolReturnsCreator(body *ast.BlockStmt) bool {
	returns := 0
	ok := true
	laneI3Walk(body, func(x ast.Node) bool {
		r, isReturn := x.(*ast.ReturnStmt)
		if !isReturn {
			return true
		}
		returns++
		if len(r.Results) == 0 || !laneI3Calls(r.Results[len(r.Results)-1], laneI3PoolCreators) {
			ok = false
		}
		return false
	})
	return returns > 0 && ok
}

// Negative control: each violation kind is detected, the classified form
// passes.
func TestQualLaneI3Item3PoolPinDetects(t *testing.T) {
	src := `package p
func flattened(f F) error {
	pool := f.pools.MiniBlocks()
	value, ok := pool.Peek(h)
	if !ok || value == nil {
		return ErrFinalityImport
	}
	return nil
}
func unclassified(f F) error {
	cache := f.pools.Transactions().ShardDataStore(id)
	if check.IfNil(cache) {
		return ErrFinalityImport
	}
	return nil
}
func unchecked(f F) error {
	value, _ := f.pool.Peek(h)
	return use(value)
}
func swallowed(f F) error {
	value, ok := f.pool.Peek(h)
	return use(value, ok2)
}
func classified(f F) error {
	pool := f.pools.UnsignedTransactions()
	cache := pool.ShardDataStore(id)
	if check.IfNil(cache) {
		return recipientPoolMiss("shard store")
	}
	value, ok := cache.Peek(h)
	if !ok {
		return recipientPoolMiss("result")
	}
	return use(value)
}
`
	file, err := parser.ParseFile(token.NewFileSet(), "synthetic.go", src, 0)
	require.NoError(t, err)
	got := laneI3PoolScanFile("synthetic.go", file, false)
	sort.Strings(got)
	require.Equal(t, []string{
		"synthetic.go:flattened flattened Peek(ok)",
		"synthetic.go:swallowed unchecked Peek(ok)",
		"synthetic.go:unchecked unchecked Peek(_)",
		"synthetic.go:unclassified unclassified ShardDataStore(cache)",
	}, got)
	classified := laneI3PoolScanFile("synthetic.go", file, true)
	sort.Strings(classified)
	require.Equal(t, []string{
		"synthetic.go:classified classified Peek(ok)",
		"synthetic.go:classified classified ShardDataStore(cache)",
	}, classified)
}
