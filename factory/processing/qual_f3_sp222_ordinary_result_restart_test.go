package processing

import (
	"bytes"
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
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// This is the ordinary native execution-result storage adapter, not an
// execution/admission or proof fixture. Native metadata is encoded from
// ordinary account roots, and no retained consumer is created.
func TestQualF3SP222OrdinaryResultRestartAndPruning(t *testing.T) {
	for _, shard := range []uint32{1, core.MetachainShardId} {
		t.Run(fmt.Sprint(shard), func(t *testing.T) {
			dir := t.TempDir()
			mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
			accounts := nativeHistoryTestAccounts(t, mar, hash)
			t.Cleanup(func() { require.NoError(t, accounts.Close()) })
			makeResult := func(epoch uint32, nonce uint64) ([]byte, []byte) {
				address := bytes.Repeat([]byte{0x35}, 32)
				account, err := accounts.LoadAccount(address)
				require.NoError(t, err)
				require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary fixture"), []byte(fmt.Sprint(nonce))))
				require.NoError(t, accounts.SaveAccount(account))
				root, err := accounts.Commit()
				require.NoError(t, err)
				var header data.HeaderHandler = &block.HeaderV3{ShardID: shard, Nonce: nonce, Round: nonce, Epoch: epoch,
					ChainID: []byte("ordinary-storage"), LastExecutionResult: &block.ExecutionResultInfo{}}
				if shard == core.MetachainShardId {
					header = &block.MetaBlockV3{Nonce: nonce, Round: nonce, Epoch: epoch, ChainID: []byte("ordinary-storage"), LastExecutionResult: &block.MetaExecutionResultInfo{}}
				}
				raw, err := mar.Marshal(header)
				require.NoError(t, err)
				key := hash.Compute(string(raw))
				base := &block.BaseExecutionResult{HeaderHash: key, HeaderNonce: nonce, HeaderRound: nonce, HeaderEpoch: epoch, RootHash: root}
				var result data.BaseExecutionResultHandler = &block.ExecutionResult{BaseExecutionResult: base}
				if shard == core.MetachainShardId {
					result = &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: base}}
				}
				raw, err = mar.Marshal(result)
				require.NoError(t, err)
				return key, raw
			}
			oldHash, oldRaw := makeResult(0, 1)
			newHash, newRaw := makeResult(4, 2)
			unit := dataRetriever.ExecutionResultsUnit
			service := dataRetriever.NewChainStorer()
			t.Cleanup(func() {
				if service != nil {
					require.NoError(t, service.CloseAll())
				}
			})
			ordinary, _ := qualEvidenceNativeStorer(t, dir, unit, 0)
			service.AddStorer(unit, ordinary)
			require.NoError(t, ordinary.PutInEpoch(oldHash, oldRaw, 0))
			ordinary.ClearCache()

			source := &drwaFinalityEvidence{storage: service, marshaller: mar, hasher: hash}
			read := func(key, expected []byte, epoch uint32) {
				t.Helper()
				actual, err := source.ExecutionResult(key, epoch)
				require.NoError(t, err)
				require.Equal(t, expected, actual)
			}
			read(oldHash, oldRaw, 0)
			require.NoError(t, service.CloseAll())
			service = nil

			// Reopen ordinary storage and the empty native retention unit.
			// A normal read may not create a retained consumer.
			service = dataRetriever.NewChainStorer()
			pins, err := openDRWAFinalityEvidenceRetention(service, dir, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), true)
			require.NoError(t, err)
			ordinary, handler := qualEvidenceNativeStorer(t, dir, unit, 0)
			service.AddStorer(unit, ordinary)
			source.storage, source.retention = service, pins
			read(oldHash, oldRaw, 0)
			require.Empty(t, pins.entries)

			for epoch := uint32(1); epoch <= 4; epoch++ {
				handler.EpochStartAction(&block.Header{Epoch: epoch})
				next := filepath.Join(dir, unit.String(), fmt.Sprint(epoch+1), "CURRENT")
				require.Eventually(t, func() bool { _, err := os.Stat(next); return err == nil }, 3*time.Second, 10*time.Millisecond)
			}
			require.NoError(t, ordinary.PutInEpoch(newHash, newRaw, 4))
			ordinary.ClearCache()
			require.NoFileExists(t, filepath.Join(dir, unit.String(), "0", "CURRENT"))
			read(newHash, newRaw, 4)
			require.Empty(t, pins.entries)
			require.NoError(t, service.CloseAll())
			service = nil

			service = dataRetriever.NewChainStorer()
			pins, err = openDRWAFinalityEvidenceRetention(service, dir, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), false)
			require.NoError(t, err)
			ordinary, _ = qualEvidenceNativeStorer(t, dir, unit, 4)
			service.AddStorer(unit, ordinary)
			source.storage, source.retention = service, pins
			read(newHash, newRaw, 4)
			require.Empty(t, pins.entries)
		})
	}
}
