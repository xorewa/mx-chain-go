package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualR22EXT3SeparateHistoryPreservesNativeRecordIdentity(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	encode := func(record interface{}) []byte {
		t.Helper()
		raw, err := mar.Marshal(record)
		require.NoError(t, err)
		return raw
	}
	dir := t.TempDir()
	chain := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, chain.CloseAll()) })
	const epoch = 2
	pins, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, true)
	require.NoError(t, err)
	source := &drwaFinalityEvidence{retention: pins, marshaller: mar, hasher: hasher, storage: chain,
		windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags(),
		nativeHistorySelection: config.DRWANativeHistoryLimits{Bytes: 16 * 1024, Entries: 64}}
	startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir}
	require.NoError(t, source.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles))

	snapshot := func() []byte {
		raw, err := pins.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, err)
		return raw
	}
	const unit = dataRetriever.ExecutionResultsUnit
	for _, test := range []struct {
		nonce        uint64
		historyFirst bool
	}{{1, false}, {2, true}} {
		origin := &block.MetaBlockV3{Nonce: test.nonce, Round: 400 + test.nonce, Epoch: epoch, TimestampMs: 1000,
			LastExecutionResult: &block.MetaExecutionResultInfo{}}
		hash := hasher.Compute(string(encode(origin)))
		result := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
			BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: origin.Nonce, HeaderEpoch: epoch, HeaderRound: origin.Round},
		}, ReceiptsHash: hasher.Compute("original receipts")}
		expected := encode(result)
		result.ReceiptsHash = hasher.Compute("different receipts under the same coordinates")
		conflicting := encode(result)
		storeAck := func(raw []byte) error {
			return source.RetainNativeRecord(unit, core.MetachainShardId, epoch, hash, raw, hasher.Compute("named native consumer"))
		}
		storeHistory := func(raw []byte) error {
			return source.PinNativeWindowRecord(unit, origin, hash, raw, nil, nil)
		}

		if test.historyFirst {
			require.NoError(t, storeHistory(expected))
			before := snapshot()
			require.Equal(t, drwa.ErrFinalityImport, storeAck(conflicting))
			require.Equal(t, before, snapshot())
			got, err := pins.read(unit, epoch, hash)
			require.ErrorIs(t, err, storage.ErrKeyNotFound)
			require.Nil(t, got)
		} else {
			require.NoError(t, storeAck(expected))
			before := snapshot()
			err := storeHistory(conflicting)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.ErrorIs(t, err, drwa.ErrFinalityImport)
			require.Equal(t, before, snapshot())
			got, err := source.windowStore.read(dataRetriever.MetaBlockUnit, hash, nil)
			require.ErrorIs(t, err, storage.ErrKeyNotFound)
			require.Nil(t, got)
		}
		require.NoError(t, storeAck(expected))
		require.NoError(t, storeHistory(expected))
		got, err := source.windowStore.read(unit, hash, nil)
		require.NoError(t, err)
		require.Equal(t, expected, got)
		got, err = pins.read(unit, epoch, hash)
		require.NoError(t, err)
		require.Equal(t, expected, got)
	}
}
