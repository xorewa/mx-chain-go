package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane I item 3 (sub-lane B): the INITIAL carried spill and the finalized
// registration anchor read this node's own records. Their faults are
// node-local at source; only facts of the authenticated selected headers are
// public refusals. Neither keeps a progress cursor: no outcome is pending.

func qualLaneI3BFactoryNodeLocal(t *testing.T, err error, name string) {
	t.Helper()
	require.Error(t, err, name)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), name)
	require.ErrorIs(t, err, vm.ErrDRWAExecution, name)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "%s: the refusal sentinel is kept for errors.Is", name)
}

func qualLaneI3BFactoryPublic(t *testing.T, err error, name string) {
	t.Helper()
	require.ErrorIs(t, err, drwa.ErrFinalityImport, name)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution, name)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), name)
}

func qualLaneI3BSpill(t *testing.T) *drwa.InitialCarriedStore {
	t.Helper()
	spill, err := drwa.NewInitialCarriedStore()
	require.NoError(t, err)
	t.Cleanup(func() { _ = spill.Close() })
	return spill
}

func TestQualLaneI3BSelectedHistoryRootSpillClasses(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	codec := &marshal.GogoProtoMarshalizer{}
	history := &nativeAcceptedHistory{shard: 0}
	binding := drwa.NativeInitialPlaneBinding{Predecessor: hasher.Compute("selected predecessor"), Root: hasher.Compute("selected root")}
	v3 := &block.HeaderV3{Nonce: 4, Round: 5, Epoch: 2, ShardID: 0}
	hash := hasher.Compute("v3 ancestor")
	root := hasher.Compute("v3 committed root")
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderNonce: v3.Nonce, HeaderRound: v3.Round, HeaderEpoch: v3.Epoch, RootHash: root,
	}}
	encoded, err := codec.Marshal(result)
	require.NoError(t, err)
	evidence := func(onRead func() ([]byte, error)) *drwaFinalityEvidence {
		return &drwaFinalityEvidence{hasher: hasher, marshaller: codec, storage: &storageMock.ChainStorerStub{
			GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
				require.Equal(t, dataRetriever.ExecutionResultsUnit, unit)
				return &storageMock.StorerStub{GetFromEpochCalled: func(key []byte, epoch uint32) ([]byte, error) {
					require.Equal(t, hash, key)
					require.Equal(t, v3.Epoch, epoch)
					return onRead()
				}}, nil
			}}}
	}
	committed := func() ([]byte, error) { return encoded, nil }

	t.Run("deterministic", func(t *testing.T) {
		spill := qualLaneI3BSpill(t)
		remaining := 4096
		_, err := evidence(committed).selectedHistoryRootSpill(history, v3, hash, binding, spill, &remaining, selectedHistoryInitial)
		qualLaneI3BFactoryPublic(t, err, "no later selected header carried the V3 result")
		legacyHash := hasher.Compute("legacy ancestor")
		require.NoError(t, spill.Put(legacyHash, encoded))
		_, err = evidence(committed).selectedHistoryRootSpill(history, &block.Header{RootHash: root}, legacyHash, binding, spill, &remaining, selectedHistoryInitial)
		qualLaneI3BFactoryPublic(t, err, "a carried result cannot replace a legacy root")
		require.Equal(t, 4096, remaining)
	})
	t.Run("node-local", func(t *testing.T) {
		spill := qualLaneI3BSpill(t)
		remaining := 4096
		require.NoError(t, spill.Put(hash, []byte("not a native result")))
		_, err := evidence(committed).selectedHistoryRootSpill(history, v3, hash, binding, spill, &remaining, selectedHistoryInitial)
		qualLaneI3BFactoryNodeLocal(t, err, "this node's own spilled bytes do not decode")

		spill = qualLaneI3BSpill(t)
		require.NoError(t, spill.Put(hash, encoded))
		// The spill fails between its read and its removal of the result.
		closing := evidence(func() ([]byte, error) {
			require.NoError(t, spill.Close())
			return encoded, nil
		})
		selected, err := closing.selectedHistoryRootSpill(history, v3, hash, binding, spill, &remaining, selectedHistoryInitial)
		qualLaneI3BFactoryNodeLocal(t, err, "the resolved result cannot be removed from this node's spill")
		require.Nil(t, selected)

		_, err = evidence(committed).selectedHistoryRootSpill(history, v3, hash, binding, spill, &remaining, selectedHistoryInitial)
		qualLaneI3BFactoryNodeLocal(t, err, "this node's spill cannot be read")
	})
	t.Run("the origin reader's refusal keeps its class", func(t *testing.T) {
		spill := qualLaneI3BSpill(t)
		remaining := 4096
		require.NoError(t, spill.Put(hash, encoded))
		_, err := evidence(func() ([]byte, error) { return []byte("other writer bytes"), nil }).
			selectedHistoryRootSpill(history, v3, hash, binding, spill, &remaining, selectedHistoryInitial)
		require.True(t, err == drwa.ErrFinalityImport, "the INITIAL walk mode's own refusal, unchanged")
		_, present, err := spill.Get(hash)
		require.NoError(t, err)
		require.True(t, present, "a refusal does not consume the carried result")
	})
	t.Run("control", func(t *testing.T) {
		spill := qualLaneI3BSpill(t)
		remaining := 4096
		require.NoError(t, spill.Put(hash, encoded))
		selected, err := evidence(committed).selectedHistoryRootSpill(history, v3, hash, binding, spill, &remaining, selectedHistoryInitial)
		require.NoError(t, err)
		require.Equal(t, root, selected)
		_, present, err := spill.Get(hash)
		require.NoError(t, err)
		require.False(t, present)
	})
}

func TestQualLaneI3BSelectedHistoryCarriedSpillClasses(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	codec := &marshal.GogoProtoMarshalizer{}
	evidence := &drwaFinalityEvidence{hasher: hasher, marshaller: codec}
	history := &nativeAcceptedHistory{shard: 0, genesisNonce: 1}
	hash := hasher.Compute("earlier selected execution")
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: 3}}
	parent := &block.HeaderV3{Nonce: 4, ExecutionResults: []*block.ExecutionResult{result}}

	spill := qualLaneI3BSpill(t)
	require.NoError(t, evidence.selectedHistoryCarriedResultsSpill(history, parent, spill, hasher.Size()))
	qualLaneI3BFactoryPublic(t, evidence.selectedHistoryCarriedResultsSpill(history, parent, spill, hasher.Size()),
		"the same native result carried twice")

	// The genesis step: every carried result must have met its origin.
	qualLaneI3BFactoryPublic(t, selectedHistoryCarriedResolved(nil, spill), "an unresolved carried result (spill)")
	qualLaneI3BFactoryPublic(t, selectedHistoryCarriedResolved(map[string]data.BaseExecutionResultHandler{string(hash): result}, nil),
		"an unresolved carried result (heap)")
	require.NoError(t, selectedHistoryCarriedResolved(nil, nil))
	require.NoError(t, selectedHistoryCarriedResolved(map[string]data.BaseExecutionResultHandler{}, qualLaneI3BSpill(t)))

	require.NoError(t, spill.Close())
	qualLaneI3BFactoryNodeLocal(t, evidence.selectedHistoryCarriedResultsSpill(history, parent, spill, hasher.Size()),
		"this node's spill cannot store the carried result")
	qualLaneI3BFactoryNodeLocal(t, selectedHistoryCarriedResolved(nil, spill), "this node's spill cannot be iterated")

	fault := errors.New("native result encoding unavailable")
	evidence.marshaller = &x52HeaderCodec{Marshalizer: codec, encode: func(interface{}) ([]byte, error) { return nil, fault }}
	require.True(t, evidence.selectedHistoryCarriedResultsSpill(history, parent, qualLaneI3BSpill(t), hasher.Size()) == drwa.ErrFinalityImport,
		"the encoding refusal is unchanged")
}
