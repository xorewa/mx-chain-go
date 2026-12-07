package processing

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
	"github.com/stretchr/testify/require"
)

// The ordinary native header read path must continue to use its native epoch
// storage when retention is installed but has no admitted consumers. Opening
// and reading the retained unit cannot create a reference or a finality
// witness. The local metadata below never enters the consensus processor.
func TestQualSP222OrdinaryHeaderReadWithRetentionRestartAndPruning(t *testing.T) {
	for _, tc := range []struct {
		name   string
		unit   dataRetriever.UnitType
		shard  uint32
		header data.HeaderHandler
	}{
		{
			name: "ordinary shard V3", unit: dataRetriever.BlockHeaderUnit, shard: 2,
			header: &block.HeaderV3{ShardID: 2, Nonce: 18, Round: 39, ChainID: []byte("local-metadata"), LastExecutionResult: &block.ExecutionResultInfo{}},
		},
		{
			name: "ordinary meta V3", unit: dataRetriever.MetaBlockUnit, shard: core.MetachainShardId,
			header: &block.MetaBlockV3{Nonce: 19, Round: 41, ChainID: []byte("local-metadata"), LastExecutionResult: &block.MetaExecutionResultInfo{}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
			raw, err := mar.Marshal(tc.header)
			require.NoError(t, err)
			hash := hasher.Compute(string(raw))
			makeSource := func(service dataRetriever.StorageService, pins *drwaFinalityEvidenceRetention) *drwaFinalityEvidence {
				return &drwaFinalityEvidence{
					headers: &pool.HeadersPoolStub{GetHeaderByHashCalled: func([]byte) (data.HeaderHandler, error) {
						return nil, storage.ErrKeyNotFound
					}},
					storage: service, marshaller: mar, hasher: hasher, retention: pins,
				}
			}
			readOrdinary := func(source *drwaFinalityEvidence) {
				t.Helper()
				view, err := source.Header(tc.shard, hash)
				require.NoError(t, err)
				require.Equal(t, tc.header, view)
				encoded, err := mar.Marshal(view)
				require.NoError(t, err)
				require.Equal(t, raw, encoded)
			}
			readNoRetention := func(source *drwaFinalityEvidence) {
				t.Helper()
				require.Empty(t, source.retention.entries)
				if tc.shard == core.MetachainShardId {
					// The dedicated retained-only consumer may not treat an
					// ordinary header's availability as a retained reference.
					_, err := source.RetainedMetaHeader(hash)
					require.ErrorIs(t, err, storage.ErrKeyNotFound)
				}
			}

			service := dataRetriever.NewChainStorer()
			pins, err := openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
			require.NoError(t, err)
			ordinary, _ := qualEvidenceNativeStorer(t, root, tc.unit, 0)
			service.AddStorer(tc.unit, ordinary)
			require.NoError(t, ordinary.PutInEpoch(hash, raw, 0))
			ordinary.ClearCache()
			source := makeSource(service, pins)
			readOrdinary(source)
			readNoRetention(source)
			require.NoError(t, service.CloseAll())

			// Restart both actual stores with empty caches; no consumer has
			// registered and no registration is inferred from a read.
			service = dataRetriever.NewChainStorer()
			pins, err = openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), false)
			require.NoError(t, err)
			ordinary, handler := qualEvidenceNativeStorer(t, root, tc.unit, 0)
			service.AddStorer(tc.unit, ordinary)
			source = makeSource(service, pins)
			readOrdinary(source)
			readNoRetention(source)

			for ep := uint32(1); ep <= 4; ep++ {
				handler.EpochStartAction(&block.Header{Epoch: ep})
				next := filepath.Join(root, tc.unit.String(), fmt.Sprint(ep+1), "CURRENT")
				require.Eventually(t, func() bool { _, err := os.Stat(next); return err == nil }, 3*time.Second, 10*time.Millisecond)
			}
			ordinary.ClearCache()
			require.NoFileExists(t, filepath.Join(root, tc.unit.String(), "0", "CURRENT"))
			_, err = source.Header(tc.shard, hash)
			require.Error(t, err)
			readNoRetention(source)
			require.NoError(t, service.CloseAll())

			service = dataRetriever.NewChainStorer()
			defer func() { require.NoError(t, service.CloseAll()) }()
			pins, err = openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), false)
			require.NoError(t, err)
			ordinary, _ = qualEvidenceNativeStorer(t, root, tc.unit, 4)
			service.AddStorer(tc.unit, ordinary)
			source = makeSource(service, pins)
			_, err = source.Header(tc.shard, hash)
			require.Error(t, err)
			readNoRetention(source)
		})
	}
}
