package processing

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// EXT-6, native read budgets: walks over native records read within
// nativeAcceptedHistory.maxBytes = AggregateBytes (8192) on 095c1e2 / d57b3335.
// The run d metablock (11783 bytes, testdata/ext6) cannot be read at all, and
// a walk of moderate native headers stops once their sum passes 8 KiB.
func qualExt6ReadOwner(t *testing.T, shard uint32, readBytes int) (*drwaFinalityEvidence, *nativeAcceptedHistory, dataRetriever.StorageService) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	service := dataRetriever.NewChainStorer()
	service.AddStorer(dataRetriever.GetHeadersDataUnit(shard), testscommon.CreateMemUnit())
	service.AddStorer(dataRetriever.GetHdrNonceHashDataUnit(shard), testscommon.CreateMemUnit())
	e := &drwaFinalityEvidence{storage: service, marshaller: mar, hasher: hasher}
	return e, &nativeAcceptedHistory{shard: shard, maxBytes: 8192, readBytes: readBytes, nonce: uint64ByteSlice.NewBigEndianConverter()}, service
}

func TestQualClaudeExt6LargeNativeHeaderReadsWithinNativeBudget(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "ext6", "meta_epoch7_nonce501.bin"))
	require.NoError(t, err)
	for _, c := range []struct {
		name      string
		readBytes int
		ok        bool
	}{{"legacy AggregateBytes budget (095c1e2)", 0, false}, {"admitted native-history budget", 8388608, true}} {
		t.Run(c.name, func(t *testing.T) {
			e, h, service := qualExt6ReadOwner(t, core.MetachainShardId, c.readBytes)
			hash := e.hasher.Compute(string(raw))
			require.NoError(t, service.Put(dataRetriever.MetaBlockUnit, hash, raw))
			require.NoError(t, service.Put(dataRetriever.MetaHdrNonceHashDataUnit, h.nonce.ToByteSlice(501), hash))
			remaining := h.nativeReadBytes()
			header, err := e.canonicalStoredHeader(h, hash, &remaining, selectedHistoryRefusal)
			if !c.ok {
				require.ErrorIs(t, err, drwa.ErrFinalityImport)
				return
			}
			require.NoError(t, err)
			require.EqualValues(t, 501, header.GetNonce())
			require.Equal(t, 8388608-len(hash)-len(raw), remaining)
		})
	}
}

func TestQualClaudeExt6NativeWalkPastAggregateBytes(t *testing.T) {
	for _, c := range []struct {
		name      string
		readBytes int
		ok        bool
	}{{"legacy AggregateBytes budget (095c1e2)", 0, false}, {"admitted native-history budget", 8388608, true}} {
		t.Run(c.name, func(t *testing.T) {
			e, h, service := qualExt6ReadOwner(t, 0, c.readBytes)
			// Twenty valid ordinary V3 shard headers of about 600 bytes each,
			// linked by PrevHash: the walk shape of the registry, finalized
			// path and resume readers (one shared remaining budget).
			var prev []byte
			var hashes [][]byte
			for i := uint64(1); i <= 20; i++ {
				hdr := &block.HeaderV3{ShardID: 0, Nonce: i, Round: i, Epoch: 1, PrevHash: prev, TimestampMs: 1000 * i,
					LeaderSignature: make([]byte, 560), LastExecutionResult: &block.ExecutionResultInfo{}}
				raw, err := e.marshaller.Marshal(hdr)
				require.NoError(t, err)
				prev = e.hasher.Compute(string(raw))
				require.NoError(t, service.Put(dataRetriever.BlockHeaderUnit, prev, raw))
				require.NoError(t, service.Put(dataRetriever.GetHdrNonceHashDataUnit(0), h.nonce.ToByteSlice(i), prev))
				hashes = append(hashes, prev)
			}
			remaining := h.nativeReadBytes()
			var err error
			for i := len(hashes) - 1; i >= 0 && err == nil; i-- {
				_, err = e.canonicalStoredHeader(h, hashes[i], &remaining, selectedHistoryRefusal)
			}
			if !c.ok {
				require.ErrorIs(t, err, drwa.ErrFinalityImport)
				return
			}
			require.NoError(t, err)
			require.Greater(t, h.nativeReadBytes()-remaining, 8192, "the walk read more than the 8 KiB frame")
		})
	}
}

func TestQualClaudeExt6NativeReadBytesSelection(t *testing.T) {
	require.Equal(t, 8192, (&nativeAcceptedHistory{maxBytes: 8192}).nativeReadBytes())
	require.Equal(t, 8388608, (&nativeAcceptedHistory{maxBytes: 8192, readBytes: 8388608}).nativeReadBytes())
	require.Equal(t, 8192, (&nativeAcceptedHistory{maxBytes: 8192, readBytes: 100}).nativeReadBytes(), "never below the legacy frame")
}
