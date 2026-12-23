package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

var errY23PendingSpill = errors.New("synthetic pending-carrier write fault")

type y23PendingSpillWriter struct {
	*initialShardHistoryFixtureSource
	writes int
}

func (w *y23PendingSpillWriter) WriteInitialShardPendingCarrier(_, _, _ []byte) error {
	w.writes++
	return errY23PendingSpill
}

func TestY23R58InitialShardPendingSpillRetainsWriteCause(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	tip := x.metas[1]
	tip.ExecutionResults = append(tip.ExecutionResults, &block.MetaExecutionResult{
		ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: bytes.Clone(x.legacy), HeaderNonce: 1, HeaderRound: 2, RootHash: bytes.Clone(x.roots[1]),
		}},
	})
	raw, err := x.f.args.Marshaller.Marshal(tip)
	require.NoError(t, err)
	hash := x.f.args.Hasher.Compute(string(raw))
	x.source.raw[string(hash)] = raw
	anchor := *x.anchor
	anchor.metaHash = hash
	writer := &y23PendingSpillWriter{initialShardHistoryFixtureSource: x.source}
	x.f.args.Source = writer
	reader := &nativeInitialShardMetaReader{owner: x.f, source: writer, remaining: x.f.args.RecipientEvidenceBytes}
	err = reader.resume(nativeInitialShardHistoryData{binding: x.binding, anchor: &anchor}, func([]byte, bool) error { return nil })
	require.Equal(t, 1, writer.writes, "the pending locator write must be reached")
	require.ErrorIs(t, err, errY23PendingSpill)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
