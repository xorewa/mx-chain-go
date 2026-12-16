package processing

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// A carried result is authority only for its exact V3 header. An older
// header's committed root must remain authoritative, and a missing or
// undecodable V3 result cannot silently substitute a root.
func TestQualX64R50SelectedHistorySpillBindsNativeRoot(t *testing.T) {
	spill, err := drwa.NewInitialCarriedStore()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spill.Close()) })
	hasher := blake2b.NewBlake2b()
	evidence := &drwaFinalityEvidence{hasher: hasher, marshaller: &marshal.GogoProtoMarshalizer{}}
	history := &nativeAcceptedHistory{shard: 0}
	predecessor := hasher.Compute("selected predecessor")
	legacyHash := hasher.Compute("legacy ancestor")
	v3Hash := hasher.Compute("v3 ancestor")
	root := hasher.Compute("committed legacy root")
	binding := drwa.NativeInitialPlaneBinding{Predecessor: predecessor, Root: hasher.Compute("selected execution root")}
	remaining := 4096

	selected, err := evidence.selectedHistoryRootSpill(history, &block.HeaderV3{}, predecessor, binding, spill, &remaining, selectedHistoryInitial)
	require.NoError(t, err)
	require.Equal(t, binding.Root, selected)
	selected[0] ^= 1
	require.NotEqual(t, binding.Root, selected, "the selected root must be cloned")

	legacy := &block.Header{RootHash: root}
	selected, err = evidence.selectedHistoryRootSpill(history, legacy, legacyHash, binding, spill, &remaining, selectedHistoryInitial)
	require.NoError(t, err)
	require.Equal(t, root, selected)
	selected[0] ^= 1
	require.NotEqual(t, root, selected, "the legacy root must be cloned")

	legacy.RootHash = root[:len(root)-1]
	selected, err = evidence.selectedHistoryRootSpill(history, legacy, legacyHash, binding, spill, &remaining, selectedHistoryInitial)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, selected)
	legacy.RootHash = root

	require.NoError(t, spill.Put(legacyHash, []byte("a result cannot replace a legacy root")))
	selected, err = evidence.selectedHistoryRootSpill(history, legacy, legacyHash, binding, spill, &remaining, selectedHistoryInitial)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, selected)
	carried, present, err := spill.Get(legacyHash)
	require.NoError(t, err)
	require.True(t, present, "refusal must not consume the unrelated result")
	require.True(t, bytes.Equal([]byte("a result cannot replace a legacy root"), carried))

	v3 := &block.HeaderV3{Nonce: 4, Round: 5, Epoch: 2, ShardID: 0}
	selected, err = evidence.selectedHistoryRootSpill(history, v3, v3Hash, binding, spill, &remaining, selectedHistoryInitial)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, selected)
	require.NoError(t, spill.Put(v3Hash, []byte("malformed native result")))
	selected, err = evidence.selectedHistoryRootSpill(history, v3, v3Hash, binding, spill, &remaining, selectedHistoryInitial)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, selected)
	carried, present, err = spill.Get(v3Hash)
	require.NoError(t, err)
	require.True(t, present, "undecodable evidence must remain available for inspection")
	require.Equal(t, []byte("malformed native result"), carried)
	require.Equal(t, 4096, remaining, "all refusals preserve the read budget")

	validHash := hasher.Compute("valid v3 ancestor")
	validRoot := hasher.Compute("valid v3 committed root")
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: validHash, HeaderNonce: v3.Nonce, HeaderRound: v3.Round,
		HeaderEpoch: v3.Epoch, RootHash: validRoot,
	}}
	encoded, err := evidence.marshaller.Marshal(result)
	require.NoError(t, err)
	require.NoError(t, spill.Put(validHash, encoded))
	stored := []byte("different writer bytes")
	evidence.storage = &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
		require.Equal(t, dataRetriever.ExecutionResultsUnit, unit)
		return &storageMock.StorerStub{GetFromEpochCalled: func(key []byte, epoch uint32) ([]byte, error) {
			require.Equal(t, validHash, key)
			require.Equal(t, v3.Epoch, epoch)
			return stored, nil
		}}, nil
	}}
	selected, err = evidence.selectedHistoryRootSpill(history, v3, validHash, binding, spill, &remaining, selectedHistoryInitial)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "a carried result needs matching native writer bytes")
	require.Nil(t, selected)
	require.Equal(t, 4096, remaining)
	_, present, err = spill.Get(validHash)
	require.NoError(t, err)
	require.True(t, present)

	stored = encoded
	selected, err = evidence.selectedHistoryRootSpill(history, v3, validHash, binding, spill, &remaining, selectedHistoryInitial)
	require.NoError(t, err)
	require.Equal(t, validRoot, selected)
	require.Equal(t, 4096-len(encoded), remaining)
	_, present, err = spill.Get(validHash)
	require.NoError(t, err)
	require.False(t, present, "the exact carried result is consumed once")
}

func TestQualX64R50SelectedHistorySpillRejectsDuplicateAndInvalidCarriedResults(t *testing.T) {
	spill, err := drwa.NewInitialCarriedStore()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spill.Close()) })
	hasher := blake2b.NewBlake2b()
	codec := &marshal.GogoProtoMarshalizer{}
	evidence := &drwaFinalityEvidence{hasher: hasher, marshaller: codec}
	history := &nativeAcceptedHistory{shard: 0, genesisNonce: 1}
	hash := hasher.Compute("earlier selected execution")
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: 3}}
	parent := &block.HeaderV3{Nonce: 4, ExecutionResults: []*block.ExecutionResult{result}}

	require.NoError(t, evidence.selectedHistoryCarriedResultsSpill(history, parent, spill, hasher.Size()))
	encoded, present, err := spill.Get(hash)
	require.NoError(t, err)
	require.True(t, present)
	want, err := codec.Marshal(result)
	require.NoError(t, err)
	require.Equal(t, want, encoded)
	require.ErrorIs(t, evidence.selectedHistoryCarriedResultsSpill(history, parent, spill, hasher.Size()), drwa.ErrFinalityImport,
		"the same native result cannot be carried twice")
	encoded, present, err = spill.Get(hash)
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, want, encoded, "duplicate refusal must preserve the first result")

	bad := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: []byte("short"), HeaderNonce: 3}}
	parent.ExecutionResults = []*block.ExecutionResult{bad}
	require.ErrorIs(t, evidence.selectedHistoryCarriedResultsSpill(history, parent, spill, hasher.Size()), drwa.ErrFinalityImport)
	_, present, err = spill.Get(bad.BaseExecutionResult.HeaderHash)
	require.NoError(t, err)
	require.False(t, present)

	parent.ExecutionResults = []*block.ExecutionResult{result}
	fault := errors.New("native result encoding unavailable")
	evidence.marshaller = &x52HeaderCodec{Marshalizer: codec, encode: func(interface{}) ([]byte, error) { return nil, fault }}
	require.ErrorIs(t, evidence.selectedHistoryCarriedResultsSpill(history, parent, spill, hasher.Size()), drwa.ErrFinalityImport)
	encoded, present, err = spill.Get(hash)
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, want, encoded)
}
