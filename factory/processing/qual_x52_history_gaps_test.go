package processing

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type x52HeaderCodec struct {
	marshal.Marshalizer
	encode func(interface{}) ([]byte, error)
}

func (c *x52HeaderCodec) Marshal(value interface{}) ([]byte, error) {
	if c.encode != nil {
		return c.encode(value)
	}
	return c.Marshalizer.Marshal(value)
}

// Every case starts with a real, hash-addressed native header. The injected
// variation is limited to the exact storage/index or codec step under test.
func TestQualX52CanonicalStoredHeaderOutcomes(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	baseCodec := &marshal.GogoProtoMarshalizer{}
	header := &block.HeaderV3{ShardID: 0, Nonce: 7, Round: 8, LastExecutionResult: &block.ExecutionResultInfo{}}
	encode := func(h *block.HeaderV3) ([]byte, []byte) {
		raw, err := baseCodec.Marshal(h)
		require.NoError(t, err)
		return raw, hasher.Compute(string(raw))
	}
	raw, hash := encode(header)
	wrongShard := *header
	wrongShard.ShardID = 1
	wrongRaw, wrongHash := encode(&wrongShard)
	fault := errors.New("native header re-encode failed")
	for _, tc := range []struct {
		name             string
		raw, hash, index []byte
		codec            marshal.Marshalizer
		want             error
	}{
		{name: "empty stored header", raw: nil, hash: hash, index: hash, codec: baseCodec, want: drwa.ErrFinalityImport},
		{name: "decoded wrong shard", raw: wrongRaw, hash: wrongHash, index: wrongHash, codec: baseCodec, want: drwa.ErrFinalityImport},
		{name: "re-encode error", raw: raw, hash: hash, index: hash, codec: &x52HeaderCodec{Marshalizer: baseCodec, encode: func(interface{}) ([]byte, error) { return nil, fault }}, want: fault},
		{name: "noncanonical re-encode", raw: raw, hash: hash, index: hash, codec: &x52HeaderCodec{Marshalizer: baseCodec, encode: func(interface{}) ([]byte, error) { return []byte("different"), nil }}, want: drwa.ErrFinalityImport},
		{name: "wrong nonce index", raw: raw, hash: hash, index: hasher.Compute("another native header"), codec: baseCodec, want: drwa.ErrFinalityImport},
		{name: "valid native header", raw: raw, hash: hash, index: hash, codec: baseCodec},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			store := &storageMock.ChainStorerStub{GetCalled: func(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
				reads++
				switch unit {
				case dataRetriever.GetHeadersDataUnit(0):
					require.Equal(t, tc.hash, key)
					return tc.raw, nil
				case dataRetriever.GetHdrNonceHashDataUnit(0):
					require.Equal(t, converter.NewBigEndianConverter().ToByteSlice(7), key)
					return tc.index, nil
				default:
					t.Fatalf("unexpected native storage unit %v", unit)
					return nil, nil
				}
			}}
			source := &drwaFinalityEvidence{hasher: hasher, marshaller: tc.codec, storage: store}
			history := &nativeAcceptedHistory{shard: 0, nonce: converter.NewBigEndianConverter()}
			budget := 4096
			got, err := source.readCanonicalStoredHeader(history, tc.hash, &budget, selectedHistoryRaw)
			if tc.want != nil {
				require.Nil(t, got)
				require.ErrorIs(t, err, tc.want)
				require.Equal(t, 4096, budget)
			} else {
				require.NoError(t, err)
				require.Equal(t, uint64(7), got.GetNonce())
				require.Equal(t, 4096-len(tc.raw)-len(tc.hash), budget)
			}
			require.Positive(t, reads)
		})
	}
}

func TestQualX52SelectedResultNilNativeStorer(t *testing.T) {
	result := &block.BaseExecutionResult{}
	for _, tc := range []struct {
		mode selectedHistoryFaultMode
		want error
	}{
		{selectedHistoryD01, vm.ErrDRWAExecution},
		{selectedHistoryRefusal, drwa.ErrFinalityImport},
	} {
		t.Run(tc.want.Error(), func(t *testing.T) {
			calls := 0
			store := &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
				calls++
				require.Equal(t, dataRetriever.ExecutionResultsUnit, unit)
				return nil, nil
			}}
			source := &drwaFinalityEvidence{storage: store}
			n, err := source.readSelectedNativeResult([]byte("selected"), 2, result, 1024, tc.mode)
			require.Zero(t, n)
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, 1, calls)
		})
	}
}

func TestQualX52D01HistoryLinkMismatchRefuses(t *testing.T) {
	cause := process.ErrNilBlockHeader
	err := selectedHistoryD01.linkError(cause)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	require.True(t, bytes.Equal([]byte(err.Error()), []byte(drwa.ErrFinalityImport.Error())))
}

var _ data.HeaderHandler = (*block.HeaderV3)(nil)
