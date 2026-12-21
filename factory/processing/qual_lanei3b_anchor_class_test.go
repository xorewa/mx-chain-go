package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// The finalized registration anchor (verifyRegistrationFinalizedAnchor)
// compares this node's own final-block tuple with its own persisted result:
// every cause is node-local; none is deterministic or pending.
func TestQualLaneI3BRegistrationFinalizedAnchorIsNodeLocal(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	codec := &marshal.GogoProtoMarshalizer{}
	history := &nativeAcceptedHistory{shard: 0}
	header := &block.HeaderV3{Nonce: 9, Round: 11, Epoch: 3, ShardID: 0}
	hash := hasher.Compute("finalized anchor header")
	root := hasher.Compute("finalized anchor root")
	anchor := holders.NewBlockInfo(hash, header.Nonce, root)
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderNonce: header.Nonce, HeaderRound: header.Round, HeaderEpoch: header.Epoch, RootHash: root,
	}}
	encoded, err := codec.Marshal(result)
	require.NoError(t, err)
	type unit struct {
		storer storage.Storer
		err    error
	}
	reader := func(read func() ([]byte, error)) unit {
		return unit{storer: &storageMock.StorerStub{GetFromEpochCalled: func(key []byte, epoch uint32) ([]byte, error) {
			require.Equal(t, hash, key)
			require.Equal(t, header.Epoch, epoch)
			return read()
		}}}
	}
	verify := func(u unit, remaining *int, a common.BlockInfo) error {
		evidence := &drwaFinalityEvidence{hasher: hasher, marshaller: codec, storage: &storageMock.ChainStorerStub{
			GetStorerCalled: func(kind dataRetriever.UnitType) (storage.Storer, error) {
				require.Equal(t, dataRetriever.ExecutionResultsUnit, kind)
				return u.storer, u.err
			}}}
		return evidence.verifyRegistrationFinalizedAnchor(history, header, a, remaining)
	}
	bytesOf := func(raw []byte) func() ([]byte, error) { return func() ([]byte, error) { return raw, nil } }
	other := func(mutate func(*block.BaseExecutionResult)) []byte {
		changed := *result.BaseExecutionResult
		mutate(&changed)
		raw, err := codec.Marshal(&block.ExecutionResult{BaseExecutionResult: &changed})
		require.NoError(t, err)
		return raw
	}
	unitFault := errors.New("execution results unit unavailable")
	readFault := errors.New("execution result read unavailable")

	remaining := 4096
	require.NoError(t, verify(reader(bytesOf(encoded)), &remaining, anchor), "control")
	require.Equal(t, 4096-len(encoded), remaining)

	for name, tc := range map[string]struct {
		u      unit
		budget int
		anchor common.BlockInfo
		cause  error
	}{
		"writer unit absent":               {u: unit{err: unitFault}, cause: unitFault},
		"writer unit nil":                  {u: unit{}},
		"record miss":                      {u: reader(func() ([]byte, error) { return nil, storage.ErrKeyNotFound }), cause: storage.ErrKeyNotFound},
		"record read fault":                {u: reader(func() ([]byte, error) { return nil, readFault }), cause: readFault},
		"closing store":                    {u: reader(func() ([]byte, error) { return nil, storage.ErrDBIsClosed }), cause: storage.ErrDBIsClosed},
		"empty record":                     {u: reader(bytesOf(nil))},
		"per-node read budget":             {u: reader(bytesOf(encoded)), budget: len(encoded) - 1},
		"undecodable record":               {u: reader(bytesOf([]byte("not an execution result")))},
		"record names another header":      {u: reader(bytesOf(other(func(r *block.BaseExecutionResult) { r.HeaderHash = hasher.Compute("x") })))},
		"record disagrees with header":     {u: reader(bytesOf(other(func(r *block.BaseExecutionResult) { r.HeaderRound++ })))},
		"record root is not the anchor's":  {u: reader(bytesOf(other(func(r *block.BaseExecutionResult) { r.RootHash = hasher.Compute("y") })))},
		"anchor nonce is not the header's": {u: reader(bytesOf(encoded)), anchor: holders.NewBlockInfo(hash, header.Nonce+1, root)},
	} {
		t.Run(name, func(t *testing.T) {
			remaining := 4096
			if tc.budget != 0 {
				remaining = tc.budget
			}
			var a common.BlockInfo = anchor
			if tc.anchor != nil {
				a = tc.anchor
			}
			err := verify(tc.u, &remaining, a)
			qualLaneI3BFactoryNodeLocal(t, err, name)
			if tc.cause != nil {
				require.ErrorIs(t, err, tc.cause, "the store cause is kept")
			}
		})
	}
}
