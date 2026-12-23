package processing

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The original X71 durability obligation is exercised through the installed
// factory path: a failed receipt payload write cannot publish a ReceiptBlock
// member even when the ordinary intermediate processor accepts the entry.
func TestQualY20NativeReceiptDurableBeforePublication(t *testing.T) {
	r := qualSP238RegisteringNew(t, core.FungibleESDT)
	failed := errors.New("receipt payload store unavailable")
	puts := 0
	store := &storageMock.ChainStorerStub{PutCalled: func(unit dataRetriever.UnitType, _, _ []byte) error {
		require.Equal(t, dataRetriever.ReceiptsUnit, unit)
		puts++
		return failed
	}}
	container := containers.NewIntermediateTransactionHandlersContainer()
	allocation := &sp280SyntheticAllocation{payer: r.issuer, slots: 1, seen: map[string]bool{}}
	journal, err := prepareDRWANativeReceiptJournal(&drwaNativeReceiptJournalInputs{allocation: allocation, maxBytes: 4096},
		r.w.source.Hasher, r.w.source.ProtoMarshalizer, r.w.shards, store, r.w.source.FeeHandler, container)
	require.NoError(t, err)
	processor, err := container.Get(block.ReceiptBlock)
	require.NoError(t, err)
	record := drwa.NativeLifecycleReceipt{
		OriginalHash: r.w.source.Hasher.Compute("native original"), Payer: bytes.Clone(r.issuer),
		FeeAtomic: big.NewInt(1), RefundAtomic: big.NewInt(0), NativeCompleted: true,
		Coordinates: drwa.SourceReceiptCoordinates{Shard: core.MetachainShardId, Epoch: 1, Nonce: 2, Round: 3},
	}
	writeErr := journal.RecordNativeLifecycleReceipt(record)
	require.ErrorIs(t, writeErr, failed)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(writeErr))
	require.Equal(t, 1, puts)
	require.Empty(t, processor.GetAllCurrentFinishedTxs())
	require.Empty(t, processor.CreateAllInterMiniBlocks())
}
