package drwa

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane J2, item 3 (R-6): per-type native record bounds and per-step metering
// on the process shard metachain-header walk. SYNTHETIC metachain headers
// (entry 253); the 11,783-byte size is run d's metablock at nonce 501.

// extendSized appends one V3 metachain header whose encoded size is exactly
// size bytes (LeaderSignature padding), carrying the next consecutive result.
func (m *jMetaChain) extendSized(t *testing.T, size int) {
	n := uint64(len(m.headers))
	parent := m.headers[n-1]
	var results []*block.MetaExecutionResult
	for k := m.carried + 1; k <= n-1; k++ {
		results = append(results, m.result(k))
	}
	info := &block.MetaExecutionResultInfo{ExecutionResult: m.result(m.carried).ExecutionResult}
	if len(results) != 0 {
		info = &block.MetaExecutionResultInfo{ExecutionResult: results[len(results)-1].ExecutionResult}
	}
	h := &block.MetaBlockV3{Nonce: n, Round: n + 1, ChainID: []byte("unit-chain"), PrevHash: m.hashes[n-1],
		PrevRandSeed: parent.GetRandSeed(), RandSeed: []byte{byte(n), byte(n >> 8), 0xee},
		LastExecutionResult: info, ExecutionResults: results}
	m.carried = n - 1
	pad := 0
	var raw []byte
	for range 8 {
		h.LeaderSignature = bytes.Repeat([]byte{0x5a}, pad)
		var err error
		raw, err = m.x.f.args.Marshaller.Marshal(h)
		require.NoError(t, err)
		if len(raw) == size {
			break
		}
		pad += size - len(raw)
	}
	require.Len(t, raw, size)
	hash := m.x.f.args.Hasher.Compute(string(raw))
	m.x.source.raw[string(hash)] = raw
	m.headers, m.hashes = append(m.headers, h), append(m.hashes, hash)
}

func (m *jMetaChain) attempts(t *testing.T) (int, error) {
	history := m.history()
	var err error
	n := 0
	for n < 10000 {
		n++
		reader := &nativeInitialShardMetaReader{owner: m.x.f, source: m.source,
			remaining: m.x.f.args.RecipientEvidenceBytes, fullDepth: true}
		err = reader.verify(history, func([]byte, bool) error { return nil })
		if !errors.Is(err, vm.ErrDRWANativeWorkPending) {
			break
		}
	}
	m.x.f.initialShardHistoryMu.Lock()
	m.x.f.initialShardHistory = nil
	m.x.f.initialShardHistoryMu.Unlock()
	return n, err
}

// An 11,783-byte metablock in the walked history no longer refuses an
// INITIAL-plane operation; with the checkpoint a caught-up block whose new
// metachain headers are production-size completes in one attempt.
func TestQualClaudeJ2R6ProductionSizeMetablockInWalkedHistory(t *testing.T) {
	m := newJMetaChain(t, 41)
	m.x.f.args.RecipientEvidenceBytes = 8192 // the 8 KiB AggregateBytes frame stays the transaction-data bound
	m.extend(t, 12, 1, 0)
	m.extendSized(t, 11783)
	m.extend(t, 12, 1, 0)
	_, err := m.attempts(t)
	require.NoError(t, err, "an authenticated 11,783-byte metablock is a valid walked record")
	require.NotNil(t, m.checkpoint(t))
	for range 3 {
		m.extendSized(t, 11783)
		m.extend(t, 1, 0, 0)
		n, err := m.attempts(t)
		require.NoError(t, err)
		require.Equal(t, 1, n, "caught up with production-size metachain headers: one attempt")
	}
}

// Over the per-type bound an authenticated record is refused by committed
// data alone (deterministic), never pending.
func TestQualClaudeJ2R6RecordOverPerTypeBoundRefused(t *testing.T) {
	m := newJMetaChain(t, 42)
	m.extend(t, 4, 0, 0)
	m.extendSized(t, NativeHeaderMaxBytes+1)
	m.extend(t, 2, 0, 0)
	_, err := m.attempts(t)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	// At the bound it is accepted.
	m = newJMetaChain(t, 43)
	m.extend(t, 4, 0, 0)
	m.extendSized(t, NativeHeaderMaxBytes)
	m.extend(t, 2, 0, 0)
	_, err = m.attempts(t)
	require.NoError(t, err)
}

type j2LatchSource struct {
	*jShardCheckpointSource
	stops    []string
	degraded []error
}

func (s *j2LatchSource) RequestDRWANodeStop(cause string, _ error) { s.stops = append(s.stops, cause) }
func (s *j2LatchSource) InitialHistoryUnavailable(_ string, err error) error {
	if errors.Is(err, ErrInitialHistoryUnavailable) || errors.Is(err, ErrInitialHistoryCorrupt) ||
		errors.Is(err, ErrInitialCheckpointCorrupt) {
		s.degraded = append(s.degraded, err)
	}
	return err
}
func (s *j2LatchSource) InitialHistoryVerified(string) {}

// A node lagging by steps (200 retained metachain headers, 8 steps per
// invocation): every attempt is pending through the V3 failure path
// (EndBlock(false), the same header begins again), the stop latch is never
// set and no degraded marker is written; the walk completes.
func TestQualClaudeJ2LaggingShardWalkRetriedAcrossBlockFailureNeverLatched(t *testing.T) {
	m := newJMetaChain(t, 44)
	m.extend(t, 200, 2, 0)
	latch := &j2LatchSource{jShardCheckpointSource: m.source}
	m.x.f.args.Source = latch
	history := m.history()
	pending := 0
	var err error
	for attempt := 0; attempt < 1000; attempt++ {
		reader := &nativeInitialShardMetaReader{owner: m.x.f, source: latch, remaining: m.x.f.args.RecipientEvidenceBytes, fullDepth: true}
		err = reader.verify(history, func([]byte, bool) error { return nil })
		if err == nil {
			break
		}
		require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending, "attempt %d", attempt)
		require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err), "the class the System VM latch never retains")
		require.Empty(t, latch.stops, "stop latch never set")
		require.Empty(t, latch.degraded)
		pending++
		m.x.clock.End(m.x.ctx)
		m.x.f.EndBlock(false)
		require.NoError(t, m.x.f.BeginBlock(m.x.header, m.x.hash))
		m.x.ctx, err = m.x.clock.Begin(m.x.header)
		require.NoError(t, err)
	}
	require.NoError(t, err)
	require.GreaterOrEqual(t, pending, 20, "the walk needed many attempts")
	require.Empty(t, latch.stops, "stop latch never set")
	require.Empty(t, latch.degraded)
	require.NotNil(t, m.checkpoint(t))
}

// Anchor reads are metered per record: two referenced records at the
// per-type bound are both read; the executing block's anchor path reads only
// through readAnchor.
func TestQualClaudeJ2R6AnchorReadsPerRecord(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	var hashes [][]byte
	for i := range 2 {
		raw := bytes.Repeat([]byte{byte(0x30 + i)}, NativeHeaderMaxBytes)
		hash := x.f.args.Hasher.Compute(string(raw))
		x.source.raw[string(hash)] = raw
		hashes = append(hashes, hash)
	}
	reader := &nativeInitialShardMetaReader{owner: x.f, source: x.source}
	for _, hash := range hashes {
		raw, err := reader.readAnchor(hash)
		require.NoError(t, err)
		require.Len(t, raw, NativeHeaderMaxBytes)
	}
	file, err := parser.ParseFile(token.NewFileSet(), "nativeInitialShardHistory.go", nil, 0)
	require.NoError(t, err)
	calls := map[string]int{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "verifyNativeInitialShardHistoryData" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "reader" {
						calls[sel.Sel.Name]++
					}
				}
			}
			return true
		})
	}
	require.Equal(t, map[string]int{"readAnchor": 2, "verify": 1}, calls)
}
