package processing

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type x64R50RejectCarriedCodec struct{ marshal.Marshalizer }

func (*x64R50RejectCarriedCodec) Marshal(interface{}) ([]byte, error) {
	return nil, errors.New("selected carried item cannot be encoded")
}

func TestQualX64R50InitialCarriedDigestRejectsOversizeAndCancelsExactReplay(t *testing.T) {
	e := &drwaFinalityEvidence{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: blake2b.NewBlake2b(),
		history: &nativeAcceptedHistory{maxBytes: 1}}
	cursor := &initialNativeHistoryCursor{CarriedDigest: make([]byte, e.hasher.Size())}
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: []byte("result"), HeaderNonce: 3}}
	hash := []byte("canonical")
	require.ErrorIs(t, e.initialNativeCarriedDigest(cursor, hash, nil), drwa.ErrFinalityImport)
	require.Equal(t, make([]byte, e.hasher.Size()), cursor.CarriedDigest)
	// R-6 (f0acb4eaba0): a carried item is a native record, bounded by the
	// per-type drwa.NativeHeaderMaxBytes on every node, not by the startup
	// record's AggregateBytes (maxBytes). An item over the per-type bound is
	// refused deterministically and leaves the cursor unchanged.
	oversize := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: []byte("result"), HeaderNonce: 3,
		RootHash: bytes.Repeat([]byte{0x64}, drwa.NativeHeaderMaxBytes)}}
	err := e.initialNativeCarriedDigest(cursor, hash, oversize)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, make([]byte, e.hasher.Size()), cursor.CarriedDigest)
	// The same oversize item is refused whatever the startup frame.
	e.history.maxBytes = 4096
	require.ErrorIs(t, e.initialNativeCarriedDigest(cursor, hash, oversize), drwa.ErrFinalityImport)
	require.Equal(t, make([]byte, e.hasher.Size()), cursor.CarriedDigest)
	require.NoError(t, e.initialNativeCarriedDigest(cursor, hash, result))
	first := bytes.Clone(cursor.CarriedDigest)
	require.NotEqual(t, make([]byte, e.hasher.Size()), first)
	require.NoError(t, e.initialNativeCarriedDigest(cursor, hash, result))
	require.Equal(t, make([]byte, e.hasher.Size()), cursor.CarriedDigest, "the same carried item cancels under XOR")
	e.marshaller = &x64R50RejectCarriedCodec{Marshalizer: e.marshaller}
	require.ErrorIs(t, e.initialNativeCarriedDigest(cursor, hash, result), drwa.ErrFinalityImport)
	require.Equal(t, make([]byte, e.hasher.Size()), cursor.CarriedDigest, "failed encoding cannot alter the cursor")
}
