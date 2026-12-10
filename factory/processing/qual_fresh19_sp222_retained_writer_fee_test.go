package processing

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Ordinary execution-result fixture data only: the real retention storage
// capability receives the native codec's output, not an appointment or a
// route-specific consumer identity.
func TestQualFresh19SP222RetainedWriterFeeThroughWindow(t *testing.T) {
	const validity = uint64(596000) // selected synthetic Q2 window, as in R17.
	for _, tc := range []struct {
		name      string
		shard     uint32
		newHeader func(uint64) data.HeaderHandler
	}{
		{"shard", 0, func(ts uint64) data.HeaderHandler {
			return &block.HeaderV3{ShardID: 0, Nonce: 13, Round: 19, Epoch: 3, TimestampMs: ts, LastExecutionResult: &block.ExecutionResultInfo{}}
		}},
		{"meta", core.MetachainShardId, func(ts uint64) data.HeaderHandler {
			return &block.MetaBlockV3{Nonce: 13, Round: 19, Epoch: 3, TimestampMs: ts, LastExecutionResult: &block.MetaExecutionResultInfo{}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
			dir := t.TempDir()
			encode := func(v interface{}) []byte {
				t.Helper()
				raw, err := mar.Marshal(v)
				require.NoError(t, err)
				return raw
			}
			h := tc.newHeader(1000)
			hash := hasher.Compute(string(encode(h)))
			edge := tc.newHeader(1000 + validity)
			edgeHash := hasher.Compute(string(encode(edge)))
			expired := tc.newHeader(1001 + validity)
			expiredHash := hasher.Compute(string(encode(expired)))
			base := &block.BaseExecutionResult{HeaderHash: hash, HeaderEpoch: 3, HeaderNonce: 13, HeaderRound: 19, RootHash: hasher.Compute("ordinary fixture state"), GasUsed: 13}
			var result data.BaseExecutionResultHandler
			if tc.shard == core.MetachainShardId {
				result = &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: base}, AccumulatedFees: big.NewInt(31), DeveloperFees: big.NewInt(3)}
			} else {
				result = &block.ExecutionResult{BaseExecutionResult: base, AccumulatedFees: big.NewInt(31), DeveloperFees: big.NewInt(3)}
			}
			raw := encode(result)
			open := func(fresh bool) (*drwaFinalityEvidence, *dataRetriever.ChainStorer) {
				t.Helper()
				service := dataRetriever.NewChainStorer()
				pins, err := openDRWAFinalityEvidenceRetention(service, dir, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), fresh)
				require.NoError(t, err)
				return &drwaFinalityEvidence{storage: service, marshaller: mar, hasher: hasher, retention: pins, windowValidity: validity, windowTimeFlags: qualWindowTimeFlags()}, service
			}
			source, service := open(true)
			t.Cleanup(func() {
				if service != nil {
					require.NoError(t, service.CloseAll())
				}
			})
			// A retained header by itself is not the native fee writer.
			require.NoError(t, source.PinNativeWindowRecord(windowHeaderUnit(tc.shard), h, hash, encode(h), nil, nil))
			before, err := source.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			got, err := qualReadNativeWindowRecord(t, source, dataRetriever.ExecutionResultsUnit, h, hash, edge, edgeHash)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Empty(t, got)
			unchanged, err := source.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			require.Equal(t, before, unchanged)

			require.NoError(t, source.PinNativeWindowRecord(dataRetriever.ExecutionResultsUnit, h, hash, raw, nil, nil))
			storer, _ := qualEvidenceNativeStorer(t, dir, dataRetriever.ExecutionResultsUnit, h.GetEpoch())
			service.AddStorer(dataRetriever.ExecutionResultsUnit, storer)
			require.NoError(t, storer.PutInEpoch(hash, raw, h.GetEpoch()))
			ordinary, err := storer.GetFromEpoch(hash, h.GetEpoch())
			require.NoError(t, err)
			require.Equal(t, raw, ordinary)
			require.NoError(t, source.AdvanceNativeWindow(edge, edgeHash))
			require.NoError(t, service.CloseAll())
			service = nil
			// The actual retention database is reopened without registering a
			// native result storer; successful reads cannot be native fallback.
			source, service = open(false)
			checkFee := func(b []byte) {
				t.Helper()
				require.Equal(t, ordinary, b)
				if tc.shard == core.MetachainShardId {
					decoded := &block.MetaExecutionResult{}
					require.NoError(t, mar.Unmarshal(decoded, b))
					require.Equal(t, big.NewInt(31), decoded.AccumulatedFees)
					require.Equal(t, big.NewInt(3), decoded.DeveloperFees)
				} else {
					decoded := &block.ExecutionResult{}
					require.NoError(t, mar.Unmarshal(decoded, b))
					require.Equal(t, big.NewInt(31), decoded.AccumulatedFees)
					require.Equal(t, big.NewInt(3), decoded.DeveloperFees)
				}
			}
			got, err = qualReadNativeWindowRecord(t, source, dataRetriever.ExecutionResultsUnit, h, hash, edge, edgeHash)
			require.NoError(t, err)
			checkFee(got)
			got, err = source.ExecutionResult(hash, h.GetEpoch())
			require.NoError(t, err)
			checkFee(got)
			require.NoError(t, source.AdvanceNativeWindow(expired, expiredHash))
			got, err = qualReadNativeWindowRecord(t, source, dataRetriever.ExecutionResultsUnit, h, hash, expired, expiredHash)
			require.ErrorIs(t, err, drwa.ErrRetainedMetaOutsideWindow)
			require.Empty(t, got)
			got, err = qualReadNativeWindowRecord(t, source, dataRetriever.ExecutionResultsUnit, h, hash, edge, edgeHash)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Empty(t, got)
		})
	}
}
