package processing

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Use the existing synthetic selected path and its persisted native writer
// records. Fault wrappers only replace the targeted error return.
func qualR24S05RawNativeHistory(t *testing.T, source *drwaFinalityEvidence, accounts *state.AccountsDB,
	binding drwa.NativeInitialPlaneBinding, origin, wantRoot []byte) {
	t.Helper()
	t.Run("raw-native-history-SYNTHETIC", func(t *testing.T) {
		h := source.history
		codec, nativeStore := source.marshaller, source.storage
		beforeRoot, err := accounts.RootHash()
		require.NoError(t, err)
		beforeRoot = bytes.Clone(beforeRoot)
		beforeJournal := accounts.JournalLen()
		unchanged := func(t *testing.T) {
			t.Helper()
			root, e := accounts.RootHash()
			require.NoError(t, e)
			require.Equal(t, beforeRoot, root)
			require.Equal(t, beforeJournal, accounts.JournalLen())
		}

		t.Run("raw-result", func(t *testing.T) {
			headerBudget := h.maxBytes
			header, err := source.canonicalStoredHeader(h, origin, &headerBudget, selectedHistoryRefusal)
			require.NoError(t, err)
			require.NotNil(t, header)
			carrier, _, _ := h.chain.GetLastExecutedBlockHeaderAndInfo()
			require.NotNil(t, carrier)
			results := carrier.GetExecutionResultsHandlers()
			require.Len(t, results, 1)
			require.NotNil(t, results[0])
			carried := results[0]
			require.Equal(t, origin, carried.GetHeaderHash())
			writer, err := nativeStore.GetStorer(dataRetriever.ExecutionResultsUnit)
			require.NoError(t, err)
			require.NotNil(t, writer)
			persisted, err := writer.GetFromEpoch(origin, header.GetEpoch())
			require.NoError(t, err)
			require.NotEmpty(t, persisted)
			encoded, err := codec.Marshal(carried)
			require.NoError(t, err)
			require.Equal(t, persisted, encoded)
			exact := len(persisted)
			require.LessOrEqual(t, exact, h.maxBytes)

			accepted := func(t *testing.T) {
				t.Helper()
				remaining := exact
				out, e := source.selectedNativeOriginResultBudgetPreservingErrors(h, header, origin, carried, &remaining)
				unchanged(t)
				require.NoError(t, e)
				require.Equal(t, wantRoot, out)
				require.Zero(t, remaining)
			}
			refuses := func(t *testing.T, result data.BaseExecutionResultHandler, allowance int, want error) {
				t.Helper()
				remaining := allowance
				out, e := source.selectedNativeOriginResultBudgetPreservingErrors(h, header, origin, result, &remaining)
				unchanged(t)
				require.Same(t, want, e)
				require.Nil(t, out)
				require.Equal(t, allowance, remaining)
			}
			accepted(t)
			t.Run("one-byte-short", func(t *testing.T) {
				refuses(t, carried, exact-1, drwa.ErrFinalityImport)
				accepted(t)
			})
			t.Run("absent-carried-result", func(t *testing.T) {
				refuses(t, nil, exact, drwa.ErrFinalityImport)
				accepted(t)
			})
			t.Run("writer-unit-error", func(t *testing.T) {
				t.Cleanup(func() { source.storage = nativeStore })
				cause := dataRetriever.ErrNoSuchStorageUnit
				source.storage = &r22HistoryUnitUnavailable{StorageService: nativeStore, failure: cause}
				refuses(t, carried, exact, cause)
				source.storage = nativeStore
				accepted(t)
			})
			t.Run("writer-epoch-read-error", func(t *testing.T) {
				t.Cleanup(func() { source.storage = nativeStore })
				cause, calls := storage.ErrDBIsClosed, 0
				source.storage = &r24S04HistoryStorage{StorageService: nativeStore, epochFault: func(key []byte, epoch uint32) error {
					require.Equal(t, origin, key)
					require.Equal(t, header.GetEpoch(), epoch)
					calls++
					return cause
				}}
				refuses(t, carried, exact, cause)
				require.Equal(t, 1, calls)
				source.storage = nativeStore
				accepted(t)
			})
			t.Run("carried-result-serialization-error", func(t *testing.T) {
				t.Cleanup(func() { source.marshaller = codec })
				cause, calls := errors.New("synthetic carried result serialization fault"), 0
				source.marshaller = &r24S04HistoryCodec{Marshalizer: codec, fault: cause, hits: &calls,
					encodeFault: func(value interface{}) bool { return value == carried }}
				refuses(t, carried, exact, cause)
				require.Equal(t, 1, calls)
				source.marshaller = codec
				accepted(t)
			})
		})

		t.Run("raw-genesis", func(t *testing.T) {
			accepted := func(t *testing.T) {
				t.Helper()
				err := source.acceptedNativeGenesisPreservingErrors(h, binding)
				unchanged(t)
				require.NoError(t, err)
			}
			accepted(t)
			t.Run("local-genesis-hash-mismatch", func(t *testing.T) {
				original := h.genesisHash
				h.genesisHash = source.hasher.Compute("SYNTHETIC changed local genesis record")
				defer func() { h.genesisHash = original }()
				fault := source.acceptedNativeGenesisPreservingErrors(h, binding)
				unchanged(t)
				require.ErrorIs(t, fault, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
			})
			t.Run("local-genesis-snapshot-mismatch", func(t *testing.T) {
				original := h.genesis
				h.genesis = append(bytes.Clone(original), 0)
				defer func() { h.genesis = original }()
				fault := source.acceptedNativeGenesisPreservingErrors(h, binding)
				unchanged(t)
				require.ErrorIs(t, fault, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
			})
			t.Run("local-chain-id-mismatch", func(t *testing.T) {
				original := h.chainID
				h.chainID = []byte("SYNTHETIC changed local chain ID")
				defer func() { h.chainID = original }()
				fault := source.acceptedNativeGenesisPreservingErrors(h, binding)
				unchanged(t)
				require.ErrorIs(t, fault, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
			})
			t.Run("different-binding-domain", func(t *testing.T) {
				bad := binding
				bad.Domain = source.hasher.Compute("SYNTHETIC different requested domain")
				fault := source.acceptedNativeGenesisPreservingErrors(h, bad)
				unchanged(t)
				require.Same(t, drwa.ErrFinalityImport, fault)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(fault))
			})
			t.Run("different-genesis-root", func(t *testing.T) {
				bad := binding
				require.NotEqual(t, binding.GenesisRoot, wantRoot)
				bad.GenesisRoot = wantRoot
				err := source.acceptedNativeGenesisPreservingErrors(h, bad)
				unchanged(t)
				require.Same(t, drwa.ErrFinalityImport, err)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
				accepted(t)
			})
			t.Run("metachain-genesis-decode-error", func(t *testing.T) {
				t.Cleanup(func() { source.marshaller = codec })
				cause, calls := errors.New("synthetic retained genesis decoding fault"), 0
				source.marshaller = &r24S04HistoryCodec{Marshalizer: codec, fault: cause, hits: &calls,
					decodeBytes: h.deployment().Header()}
				err := source.acceptedNativeGenesisPreservingErrors(h, binding)
				unchanged(t)
				require.ErrorIs(t, err, cause)
				require.ErrorIs(t, err, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
				require.Equal(t, 1, calls)
				source.marshaller = codec
				accepted(t)
			})
			t.Run("local-genesis-serialization-error", func(t *testing.T) {
				t.Cleanup(func() { source.marshaller = codec })
				cause, calls := errors.New("synthetic local genesis serialization fault"), 0
				source.marshaller = &r24S04HistoryCodec{Marshalizer: codec, fault: cause, hits: &calls,
					encodeFault: func(value interface{}) bool {
						header, ok := value.(data.HeaderHandler)
						return ok && header.GetNonce() == h.genesisNonce && header.GetShardID() == h.shard
					}}
				err := source.acceptedNativeGenesisPreservingErrors(h, binding)
				unchanged(t)
				require.ErrorIs(t, err, cause)
				require.ErrorIs(t, err, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
				require.Equal(t, 1, calls)
				source.marshaller = codec
				accepted(t)
			})
		})
	})
}
