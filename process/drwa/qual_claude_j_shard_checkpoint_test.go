package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"math/rand"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane J, item 6 (R-2), process side: the extending checkpoint of the shard
// INITIAL metachain-header walk (R-8 M1: no metachain state is read).
// SYNTHETIC TEST-ONLY metachain headers (entry 253); validator, hashing,
// marshalling and the walk code are real.

type jShardCheckpointSource struct {
	*initialShardHistoryFixtureSource
	checkpoints map[string][]byte
}

func (s *jShardCheckpointSource) ReadInitialShardHistoryCheckpoint(identity []byte) ([]byte, error) {
	raw, ok := s.checkpoints[string(identity)]
	if !ok {
		return nil, storage.ErrKeyNotFound
	}
	return bytes.Clone(raw), nil
}

func (s *jShardCheckpointSource) WriteInitialShardHistoryCheckpoint(identity, raw []byte) error {
	s.checkpoints[string(identity)] = bytes.Clone(raw)
	return nil
}

type jMetaChain struct {
	x       *initialShardHistoryFixture
	source  *jShardCheckpointSource
	headers []data.HeaderHandler // index = nonce
	hashes  [][]byte
	carried uint64
	rng     *rand.Rand
}

func newJMetaChain(t *testing.T, seed int64) *jMetaChain {
	x := newInitialShardHistoryFixture(t, true)
	source := &jShardCheckpointSource{initialShardHistoryFixtureSource: x.source, checkpoints: map[string][]byte{}}
	x.f.args.Source = source
	genesis := &block.MetaBlock{}
	require.NoError(t, x.f.args.Marshaller.Unmarshal(genesis, x.source.raw[string(x.binding.GenesisHash)]))
	legacy := &block.MetaBlock{}
	require.NoError(t, x.f.args.Marshaller.Unmarshal(legacy, x.source.raw[string(x.legacy)]))
	return &jMetaChain{x: x, source: source,
		headers: []data.HeaderHandler{genesis, legacy, x.metas[0], x.metas[1]},
		hashes:  [][]byte{x.binding.GenesisHash, x.legacy, x.origin, x.tip}, carried: 2, rng: rand.New(rand.NewSource(seed))}
}

func (m *jMetaChain) result(n uint64) *block.MetaExecutionResult {
	h := m.headers[n]
	return &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: m.hashes[n], HeaderNonce: n, HeaderEpoch: h.GetEpoch(), HeaderRound: h.GetRound(),
		RootHash: m.x.f.args.Hasher.Compute(fmt.Sprintf("meta root %d", n))}}}
}

// extend appends V3 metachain headers carrying consecutive results with a
// random lag (every result carried exactly once).
func (m *jMetaChain) extend(t *testing.T, count, lag int, salt byte) {
	for range count {
		n := uint64(len(m.headers))
		parent := m.headers[n-1]
		upto := n - 1
		if lag > 0 {
			upto = max(m.carried, n-1-uint64(m.rng.Intn(lag+1)))
		}
		var results []*block.MetaExecutionResult
		for k := m.carried + 1; k <= upto; k++ {
			results = append(results, m.result(k))
		}
		info := &block.MetaExecutionResultInfo{ExecutionResult: m.result(m.carried).ExecutionResult}
		if len(results) != 0 {
			info = &block.MetaExecutionResultInfo{ExecutionResult: results[len(results)-1].ExecutionResult}
		}
		h := &block.MetaBlockV3{Nonce: n, Round: n + 1, ChainID: []byte("unit-chain"), PrevHash: m.hashes[n-1],
			PrevRandSeed: parent.GetRandSeed(), RandSeed: []byte{byte(n), byte(n >> 8), salt},
			LastExecutionResult: info, ExecutionResults: results}
		m.carried = upto
		raw, err := m.x.f.args.Marshaller.Marshal(h)
		require.NoError(t, err)
		hash := m.x.f.args.Hasher.Compute(string(raw))
		m.x.source.raw[string(hash)] = raw
		m.headers, m.hashes = append(m.headers, h), append(m.hashes, hash)
	}
}

func (m *jMetaChain) truncate(n uint64) {
	m.headers, m.hashes = m.headers[:n+1], m.hashes[:n+1]
	m.carried = 0
	for k := uint64(2); k <= n; k++ {
		for _, r := range m.headers[k].GetExecutionResultsHandlers() {
			m.carried = max(m.carried, r.GetHeaderNonce())
		}
	}
}

func (m *jMetaChain) history() nativeInitialShardHistoryData {
	tip := uint64(len(m.hashes) - 1)
	executed := m.carried
	r := m.result(executed)
	return nativeInitialShardHistoryData{binding: m.x.binding, anchor: &metaRegistryAnchor{candidateHash: m.x.binding.Executing,
		metaHash: m.hashes[tip], executedHash: m.hashes[executed], root: r.GetRootHash(),
		nonce: executed, round: m.headers[executed].GetRound(), epoch: m.headers[executed].GetEpoch()}}
}

type jShardRun struct {
	err         error
	invocations int
	reads       int
}

func (m *jMetaChain) run() jShardRun {
	var out jShardRun
	before := m.x.source.reads
	history := m.history()
	for out.invocations < 10000 {
		out.invocations++
		reader := &nativeInitialShardMetaReader{owner: m.x.f, source: m.source,
			remaining: m.x.f.args.RecipientEvidenceBytes, fullDepth: true}
		out.err = reader.verify(history, func([]byte, bool) error { return nil })
		if errors.Is(out.err, vm.ErrDRWANativeWorkPending) {
			continue
		}
		break
	}
	out.reads = m.x.source.reads - before
	m.x.f.initialShardHistoryMu.Lock()
	m.x.f.initialShardHistory = nil
	m.x.f.initialShardHistoryMu.Unlock()
	return out
}

func (m *jMetaChain) checkpoint(t *testing.T) *initialShardCheckpoint {
	reader := &nativeInitialShardMetaReader{owner: m.x.f, source: m.source}
	identity, err := reader.shardCheckpointIdentity(m.history())
	require.NoError(t, err)
	c, err := m.x.f.loadShardCheckpoint(identity)
	require.NoError(t, err)
	return c
}

// Caught up at H = 1000 metachain headers: the first walk pays the history
// once; each later metachain anchor extends in one invocation with O(new)
// retained-header reads. A fork below the checkpoint falls back.
func TestQualClaudeJShardCheckpointCaughtUpPerBlockAtH1000(t *testing.T) {
	m := newJMetaChain(t, 1)
	m.extend(t, 997, 2, 0)
	first := m.run()
	require.NoError(t, first.err)
	require.Greater(t, first.invocations, 100, "the first walk pays the history once (pending, retried)")
	cp := m.checkpoint(t)
	require.NotNil(t, cp)
	require.LessOrEqual(t, cp.XNonce, m.carried, "anchored at or below the executed nonce")
	t.Logf("H=%d first walk: %d invocations, %d reads; checkpoint X=%d", len(m.hashes)-1, first.invocations, first.reads, cp.XNonce)
	for block := 0; block < 20; block++ {
		m.extend(t, 1, 1, 0)
		prev := m.checkpoint(t)
		run := m.run()
		require.NoError(t, run.err)
		require.Equal(t, 1, run.invocations, "caught up: one invocation, never pending")
		walked := len(m.hashes) - 1 - int(prev.XNonce) + 1
		require.LessOrEqual(t, run.reads, 2*walked+2, "O(new headers) reads")
		if block == 0 {
			t.Logf("caught-up block: %d reads, %d steps (X=%d)", run.reads, walked, prev.XNonce)
		}
	}
	old := m.checkpoint(t)
	m.truncate(old.XNonce - 2)
	m.extend(t, 6, 1, 7)
	fork := m.run()
	require.NoError(t, fork.err)
	require.Greater(t, fork.invocations, 1, "fork below the checkpoint: full walk")
	require.False(t, sameShardCheckpointState(old, m.checkpoint(t)))
}

func TestQualClaudeJShardCheckpointCorruptIsLocalRecordFault(t *testing.T) {
	m := newJMetaChain(t, 2)
	m.extend(t, 60, 1, 0)
	require.NoError(t, m.run().err)
	require.Len(t, m.source.checkpoints, 1)
	for identity, raw := range m.source.checkpoints {
		raw[len(raw)/2] ^= 1
		m.source.checkpoints[identity] = raw
	}
	m.extend(t, 1, 0, 0)
	got := m.run()
	require.ErrorIs(t, got.err, vm.ErrDRWAExecution)
	require.NotErrorIs(t, got.err, vm.ErrDRWANativeWorkPending)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got.err))
}

// The monotonicity premise of the splice (nativeInitialPlane.go:614-618):
// the root check is strict at the selected predecessor and relaxed at older
// roots; a root that passes strictly passes relaxed, so a root checked
// strictly as an old target and relaxed as history is never refused later.
func TestQualClaudeJStrictRootCheckImpliesRelaxed(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	r := x.f.holderPrior
	db := x.local
	commit := func() []byte {
		root, err := db.Commit()
		require.NoError(t, err)
		return root
	}
	var roots [][]byte
	roots = append(roots, x.binding.Root) // system account with data, no head
	system, err := db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue([]byte(networkPlaneHeadKey), []byte("head")))
	require.NoError(t, db.SaveAccount(system))
	roots = append(roots, commit()) // plane head present
	require.NoError(t, db.RemoveAccount(core.SystemAccountAddress))
	roots = append(roots, commit()) // system account absent
	empty, err := db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, db.SaveAccount(empty))
	roots = append(roots, commit()) // system account with an empty data trie
	other, err := db.LoadAccount(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	require.NoError(t, db.SaveAccount(other))
	roots = append(roots, commit())
	relaxedOnly := 0
	for i, root := range roots {
		strict := r.withNativeSystemTrieMode(root, true, false, r.requireNativeInitialNonmembership)
		relaxed := r.withNativeSystemTrieMode(root, true, true, r.requireNativeInitialNonmembership)
		if strict == nil {
			require.NoError(t, relaxed, "root %d: strict success implies relaxed success", i)
		} else if relaxed == nil {
			relaxedOnly++
		}
	}
	require.Positive(t, relaxedOnly, "relaxed adds accepting cases (absent account, empty child)")

	// AST pin of the strictness expression.
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "nativeInitialPlane.go", nil, 0)
	require.NoError(t, err)
	var found []string
	ast.Inspect(file, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "verifyNativeInitialSelectedState" {
			return true
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			assign, ok := n.(*ast.AssignStmt)
			if ok && len(assign.Lhs) == 1 {
				if id, ok := assign.Lhs[0].(*ast.Ident); ok && id.Name == "allowAbsent" {
					var b strings.Builder
					require.NoError(t, printer.Fprint(&b, fset, assign.Rhs[0]))
					found = append(found, b.String())
				}
			}
			return true
		})
		return false
	})
	require.Equal(t, []string{"!bytes.Equal(root, candidate.Root) && !(genesis && candidate.Shard == core.MetachainShardId)"}, found)
}
