package processing

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane J2, item 3 (R-6): per-type native record bound and per-step metering
// in the factory INITIAL walks. SYNTHETIC chain (entry 253).

// extendSized appends one V3 shard header of exactly size encoded bytes that
// carries every result up to its parent.
func (c *jChain) extendSized(size int) {
	n := uint64(len(c.headers))
	parent := c.headers[n-1]
	h := &block.HeaderV3{ShardID: 0, Nonce: n, Round: n, Epoch: 0, PrevHash: c.hashes[n-1], PrevRandSeed: parent.GetRandSeed(),
		RandSeed: []byte{byte(n), byte(n >> 8), 0xee}, ChainID: c.chainID, SoftwareVersion: []byte("fixture"),
		LastExecutionResult: &block.ExecutionResultInfo{}}
	var results []data.BaseExecutionResultHandler
	for k := c.carried + 1; k <= n-1; k++ {
		results = append(results, c.result(k))
	}
	require.NoError(c.t, h.SetExecutionResultsHandlers(results))
	c.carried = n - 1
	pad := 0
	var raw []byte
	for range 8 {
		h.LeaderSignature = bytes.Repeat([]byte{0x5a}, pad)
		var err error
		raw, err = c.mar.Marshal(h)
		require.NoError(c.t, err)
		if len(raw) == size {
			break
		}
		pad += size - len(raw)
	}
	require.Len(c.t, raw, size)
	hash := jHasher.Compute(string(raw))
	c.headers, c.hashes = append(c.headers, h), append(c.hashes, hash)
	c.roots = append(c.roots, jHasher.Compute(fmt.Sprintf("root %d sized", n)))
	c.storeHeader(h, hash)
	resultRaw, err := c.mar.Marshal(c.result(n))
	require.NoError(c.t, err)
	require.NoError(c.t, c.results.PutInEpoch(hash, resultRaw, 0))
}

// An 11,783-byte header in the walked own-chain history no longer refuses an
// INITIAL-plane operation (the history frame is 8 KiB); caught up, one
// attempt per block with production-size headers.
func TestQualClaudeJ2R6ProductionSizeHeaderInWalkedHistory(t *testing.T) {
	for _, mode := range []uint8{initialNativeCanonical, initialNativeState} {
		t.Run(fmt.Sprint("mode-", mode), func(t *testing.T) {
			c := newJChain(t, 51)
			c.extend(10, 2, 0)
			c.catchUp(0)
			c.extendSized(11783)
			c.extend(6, 0, 0)
			node := j2Start(t, c)
			require.NoError(t, c.run(node.source, c.target(1), mode, nil, j2Label(mode)).err)
			for range 3 {
				c.extendSized(11783)
				c.extend(1, 0, 0)
				r := c.run(node.source, c.target(1), mode, nil, j2Label(mode))
				require.NoError(t, r.err)
				require.Equal(t, 1, r.invocations, "caught up with production-size headers: one attempt")
			}
			require.Empty(t, node.stops)
		})
	}
}

func TestQualClaudeJ2R6HeaderOverPerTypeBoundRefused(t *testing.T) {
	c := newJChain(t, 52)
	c.extend(4, 0, 0)
	c.extendSized(drwa.NativeHeaderMaxBytes + 1)
	c.extend(2, 0, 0)
	node := j2Start(t, c)
	r := c.run(node.source, c.target(1), initialNativeCanonical, nil, initialCheckpointCanonicalSemantics)
	require.ErrorIs(t, r.err, drwa.ErrFinalityImport)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(r.err), "decided by committed data alone")
	require.Empty(t, node.stops)
}

// G-3: a node history budget below the per-type bound is a configuration
// fault at startup; the shipped localnet selection (8,388,608 bytes, X65 R2)
// is above it.
func TestQualClaudeJ2R6NodeBudgetBelowPerTypeBound(t *testing.T) {
	size := jHasher.Size()
	step := drwa.NativeRecordStepBytes(size)
	require.Equal(t, 1<<21, drwa.NativeHeaderMaxBytes)
	require.NoError(t, requireNativeHistoryRecordBound(config.DRWANativeHistoryLimits{Bytes: 8388608, Entries: 32768}, size),
		"the shipped localnet NativeHistory selection (X65 R2) starts")
	require.NoError(t, requireNativeHistoryRecordBound(config.DRWANativeHistoryLimits{Bytes: step, Entries: 1}, size), "exactly one record")
	require.NoError(t, requireNativeHistoryRecordBound(config.DRWANativeHistoryLimits{}, size), "no selection: the legacy journal")
	for _, small := range []int{step - 1, 32 * 1024, 8192} {
		err := requireNativeHistoryRecordBound(config.DRWANativeHistoryLimits{Bytes: small, Entries: 64}, size)
		require.ErrorIs(t, err, vm.ErrDRWAExecution, "%d", small)
		require.Contains(t, err.Error(), "DRWA node configuration: NativeHistory.Bytes below the per-type native record bound")
	}
	// Pin: the construction owner applies the check to its selection.
	file, err := parser.ParseFile(token.NewFileSet(), "drwaFinalityImport.go", nil, 0)
	require.NoError(t, err)
	called := false
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "newDRWAFinalityImport" {
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "requireNativeHistoryRecordBound" {
						called = true
					}
				}
				return true
			})
		}
	}
	require.True(t, called, "newDRWAFinalityImport applies G-3")
}

// A carried execution result record over the 8 KiB frame (11,783 bytes) is a
// valid native record of the state walk: its root is read under the per-step
// per-type allowance.
func TestQualClaudeJ2R6ProductionSizeResultInWalkedHistory(t *testing.T) {
	c := newJChain(t, 53)
	c.resultPad = map[uint64]int{}
	c.extend(6, 0, 0)
	n := uint64(len(c.headers))
	c.resultPad[n] = 11783
	c.extend(1, 0, 0) // header n; its result is carried by header n+1
	c.extend(4, 0, 0)
	raw, err := c.mar.Marshal(c.result(n))
	require.NoError(t, err)
	require.Greater(t, len(raw), 8192)
	node := j2Start(t, c)
	r := c.run(node.source, c.target(1), initialNativeState, nil, initialCheckpointStateSemantics)
	require.NoError(t, r.err)
	require.Positive(t, r.roots)
}
