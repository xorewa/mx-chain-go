package block

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
	"github.com/stretchr/testify/require"
)

type c2jSelectedMetaOwner struct {
	active         bool
	captureEnabled bool
	calls          []string
	err            error
	postNonce      uint64
}

func (*c2jSelectedMetaOwner) BeginBlock(data.HeaderHandler, []byte) error { return nil }
func (*c2jSelectedMetaOwner) EndBlock(bool)                               {}
func (o *c2jSelectedMetaOwner) IsInterfaceNil() bool                      { return o == nil }
func (o *c2jSelectedMetaOwner) SelectedMetaContextActive(data.ShardHeaderHandler) bool {
	return o.active
}
func (o *c2jSelectedMetaOwner) SelectedMetaContextCaptureEnabled(data.ShardHeaderHandler) bool {
	return o.active || o.captureEnabled
}
func (o *c2jSelectedMetaOwner) CaptureValidatedMetaContext(_ data.ShardHeaderHandler, blockHash, preHash []byte, preNonce uint64) error {
	o.calls = append(o.calls, "capture")
	if len(blockHash) != 32 || len(preHash) != 32 || preNonce != 3 {
		return errors.New("wrong validated capture")
	}
	return o.err
}
func (o *c2jSelectedMetaOwner) PrepareSelectedMetaContext(_ data.ShardHeaderHandler, blockHash, preHash []byte, preNonce uint64,
	postHash []byte, postNonce uint64) error {
	o.calls = append(o.calls, "prepare")
	want := uint64(3)
	if o.postNonce != 0 {
		want = o.postNonce
	}
	if len(blockHash) != 32 || len(preHash) != 32 || preNonce != 3 || len(postHash) != 32 || postNonce != want {
		return errors.New("wrong prepared prefix")
	}
	return o.err
}

// The optional capture probe is absent in this owner. Native execution must
// still leave an inactive candidate untouched.
type c2jLegacySelectedMetaOwner struct{ active bool }

func (*c2jLegacySelectedMetaOwner) BeginBlock(data.HeaderHandler, []byte) error { return nil }
func (*c2jLegacySelectedMetaOwner) EndBlock(bool)                               {}
func (o *c2jLegacySelectedMetaOwner) IsInterfaceNil() bool                      { return o == nil }
func (o *c2jLegacySelectedMetaOwner) SelectedMetaContextActive(data.ShardHeaderHandler) bool {
	return o.active
}
func (*c2jLegacySelectedMetaOwner) CaptureValidatedMetaContext(data.ShardHeaderHandler, []byte, []byte, uint64) error {
	return errors.New("inactive candidate reached capture")
}
func (*c2jLegacySelectedMetaOwner) PrepareSelectedMetaContext(data.ShardHeaderHandler, []byte, []byte, uint64, []byte, uint64) error {
	return errors.New("inactive candidate reached prepare")
}
func (*c2jLegacySelectedMetaOwner) CompleteSelectedMetaContext(data.ShardHeaderHandler, []byte, []byte, uint64) error {
	return errors.New("inactive candidate reached completion")
}
func (o *c2jSelectedMetaOwner) CompleteSelectedMetaContext(_ data.ShardHeaderHandler, blockHash, postHash []byte, postNonce uint64) error {
	o.calls = append(o.calls, "complete")
	if len(blockHash) != 32 || len(postHash) != 32 || postNonce != 3 {
		return errors.New("wrong native commit prefix")
	}
	return o.err
}

var _ process.DRWAFinalityImportHandler = (*c2jSelectedMetaOwner)(nil)
var _ process.DRWASelectedMetaContextHandler = (*c2jSelectedMetaOwner)(nil)

func TestC2JCanonicalInitialPredecessorNativeHooks(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	meta := &block.MetaBlock{Nonce: 3, RandSeed: []byte{3}}
	metaHash, err := core.CalculateHash(mar, hasher, meta)
	require.NoError(t, err)
	header := &block.HeaderV3{ShardID: 0, Nonce: 4, PrevHash: hasher.Compute("selected parent")}
	headerHash, err := core.CalculateHash(mar, hasher, header)
	require.NoError(t, err)
	owner := &c2jSelectedMetaOwner{active: true}
	sp := &shardProcessor{baseProcessor: &baseProcessor{drwaFinalityImport: owner,
		marshalizer: mar, hasher: hasher, blockTracker: &mock.BlockTrackerMock{
			GetLastCrossNotarizedHeaderCalled: func(shard uint32) (data.HeaderHandler, []byte, error) {
				require.Equal(t, core.MetachainShardId, shard)
				return meta, metaHash, nil
			},
		}}}
	require.NoError(t, sp.captureSelectedMetaPredecessor(header, meta, metaHash))
	require.NoError(t, sp.prepareSelectedMetaContext(header, headerHash))
	require.NoError(t, sp.completeSelectedMetaContext(header, headerHash))
	require.Equal(t, []string{"capture", "prepare", "complete"}, owner.calls)

	owner.calls, owner.active = nil, false
	owner.captureEnabled = true
	require.NoError(t, sp.captureSelectedMetaPredecessor(header, meta, hasher.Compute("ordinary tracker mismatch")))
	require.Equal(t, []string{"capture"}, owner.calls)
	owner.calls, owner.err = nil, errors.New("ordinary observation unavailable")
	require.NoError(t, sp.captureSelectedMetaPredecessor(header, meta, metaHash))
	require.Equal(t, []string{"capture"}, owner.calls, "an ordinary observation has no failure authority")
	owner.err = nil
	owner.calls, owner.captureEnabled = nil, false
	require.NoError(t, sp.captureSelectedMetaPredecessor(header, meta, metaHash))
	require.NoError(t, sp.prepareSelectedMetaContext(header, headerHash))
	require.NoError(t, sp.completeSelectedMetaContext(header, headerHash))
	require.Empty(t, owner.calls, "ordinary path does not use the DRWA record")

	owner.active, owner.err = true, errors.New("native record unavailable")
	require.ErrorIs(t, sp.captureSelectedMetaPredecessor(header, meta, metaHash), owner.err)
	require.ErrorIs(t, sp.prepareSelectedMetaContext(header, headerHash), owner.err)
	require.ErrorIs(t, sp.completeSelectedMetaContext(header, headerHash), owner.err)

	owner.err = nil
	before := len(owner.calls)
	_, err = sp.selectedMetaNotarizedHash(nil, nil)
	require.ErrorIs(t, err, process.ErrNilBlockHeader)
	_, err = sp.selectedMetaNotarizedHash(meta, hasher.Compute("wrong tracker hash"))
	require.ErrorIs(t, err, process.ErrBlockHashDoesNotMatch)
	require.ErrorIs(t, sp.captureSelectedMetaPredecessor(header, meta, hasher.Compute("wrong tracker hash")),
		process.ErrBlockHashDoesNotMatch)
	require.ErrorIs(t, sp.captureSelectedMetaPredecessor(header, nil, nil), process.ErrNilBlockHeader)
	require.Len(t, owner.calls, before, "failed validation cannot reach the record owner")

	trackerFailure := errors.New("cross notarization tracker unavailable")
	sp.blockTracker = &mock.BlockTrackerMock{GetLastCrossNotarizedHeaderCalled: func(uint32) (data.HeaderHandler, []byte, error) {
		return nil, nil, trackerFailure
	}}
	require.ErrorIs(t, sp.prepareSelectedMetaContext(header, headerHash), trackerFailure)
	require.ErrorIs(t, sp.completeSelectedMetaContext(header, headerHash), trackerFailure)
	require.Len(t, owner.calls, before, "a missing native tracker never yields a prepared or complete record")

	sp.drwaFinalityImport = &c2jLegacySelectedMetaOwner{}
	require.NoError(t, sp.captureSelectedMetaPredecessor(header, meta, metaHash))
	sp.drwaFinalityImport = owner
	sp.blockTracker = &mock.BlockTrackerMock{GetLastCrossNotarizedHeaderCalled: func(uint32) (data.HeaderHandler, []byte, error) {
		return meta, hasher.Compute("stale native tracker identity"), nil
	}}
	require.ErrorIs(t, sp.prepareSelectedMetaContext(header, headerHash), process.ErrBlockHashDoesNotMatch)
	require.ErrorIs(t, sp.completeSelectedMetaContext(header, headerHash), process.ErrBlockHashDoesNotMatch)
	require.Len(t, owner.calls, before, "stale native tracker cannot reach the record owner")

	marshalFailure := errors.New("native header marshal unavailable")
	sp.marshalizer = &mock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) {
		return nil, marshalFailure
	}}
	_, err = sp.selectedMetaNotarizedHash(meta, nil)
	require.ErrorIs(t, err, marshalFailure)
	require.ErrorIs(t, sp.captureSelectedMetaPredecessor(header, meta, metaHash), marshalFailure)
	owner.active, owner.captureEnabled = false, true
	require.NoError(t, sp.captureSelectedMetaPredecessor(header, meta, metaHash),
		"an ordinary observation cannot make failed serialization fatal")
	sp.marshalizer = mar
	owner.active, owner.captureEnabled = true, false
	sp.blockTracker = &mock.BlockTrackerMock{GetLastCrossNotarizedHeaderCalled: func(uint32) (data.HeaderHandler, []byte, error) {
		return meta, metaHash, nil
	}}

	missingMeta := hasher.Compute("missing referenced meta")
	header.MetaBlockHashes = [][]byte{missingMeta}
	headerHash, err = core.CalculateHash(mar, hasher, header)
	require.NoError(t, err)
	lookupFailure := errors.New("referenced meta header absent")
	sp.dataPool = &dataRetrieverMock.PoolsHolderStub{HeadersCalled: func() dataRetriever.HeadersPool {
		return &pool.HeadersPoolStub{GetHeaderByHashCalled: func([]byte) (data.HeaderHandler, error) {
			return nil, lookupFailure
		}}
	}}
	require.ErrorIs(t, sp.prepareSelectedMetaContext(header, headerHash), lookupFailure)

	next := &block.MetaBlock{Nonce: 4, RandSeed: []byte{4}}
	nextHash, err := core.CalculateHash(mar, hasher, next)
	require.NoError(t, err)
	header.MetaBlockHashes = [][]byte{nextHash}
	headerHash, err = core.CalculateHash(mar, hasher, header)
	require.NoError(t, err)
	sp.dataPool = &dataRetrieverMock.PoolsHolderStub{HeadersCalled: func() dataRetriever.HeadersPool {
		return &pool.HeadersPoolStub{GetHeaderByHashCalled: func(actual []byte) (data.HeaderHandler, error) {
			require.Equal(t, nextHash, actual)
			return next, nil
		}}
	}}
	sp.shardCoordinator = mock.NewOneShardCoordinatorMock()
	owner.postNonce = 4
	require.NoError(t, sp.prepareSelectedMetaContext(header, headerHash))
	require.Equal(t, "prepare", owner.calls[len(owner.calls)-1], "fully processed referenced meta advances the selected prefix")
}
