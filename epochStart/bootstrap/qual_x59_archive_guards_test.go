package bootstrap

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/epochStart/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

func TestQualX31ArchiveRejectsInconsistentNativeRecordsBeforePublish(t *testing.T) {
	boot, _, anchor, _ := x31FullDepthSource(t, 9, 7, 1, 0)
	codec := boot.coreComponentsHolder.InternalMarshalizer()
	coreComponents := boot.coreComponentsHolder.(*mock.CoreComponentsMock)
	anchorHash, err := core.CalculateHash(codec, coreComponents.Hasher(), anchor)
	require.NoError(t, err)
	proof := x31ReplayProof(anchor, anchorHash)
	require.True(t, boot.dataPool.Proofs().AddProof(proof))
	proof.HeaderHash = []byte("different hash in proof payload")
	_, err = boot.drwaEpochStartProofRecord(anchor, anchorHash)
	require.ErrorIs(t, err, common.ErrInvalidHeaderProof)

	boot.drwaHistoryHeaders = []data.HeaderHandler{nil, &block.MetaBlockV3{}}
	boot.drwaContinuationObserver()(anchor, []byte("different native continuation hash"))
	ordinary := dataRetriever.NewChainStorer()
	require.ErrorIs(t, boot.persistDRWABootstrapReplay(ordinary, nil, anchor), process.ErrBlockHashDoesNotMatch)
	boot.drwaShardContinuation = nil

	failure := errors.New("injected encoding failure")
	rejectMarshalOf := func(reject any) {
		coreComponents.IntMarsh = &marshallerMock.MarshalizerStub{
			MarshalCalled: func(value interface{}) ([]byte, error) {
				if value == reject {
					return nil, failure
				}
				return codec.Marshal(value)
			},
		}
	}
	rejectMarshalOf(anchor)
	_, err = boot.appendDRWAHeaderRecords(nil, anchor, anchorHash)
	require.ErrorIs(t, err, failure)
	peer := &block.MiniBlock{Type: block.PeerBlock}
	rejectMarshalOf(peer)
	require.ErrorIs(t, boot.persistDRWABootstrapReplay(ordinary, []*block.MiniBlock{peer}, anchor), failure)

	status := boot.nodesConfigHandler.(*syncValidatorStatus)
	status.drwaValidatorInfo = nil
	info := &state.ShardValidatorInfo{PublicKey: []byte("qualified validator")}
	status.captureDRWAReplayValidatorInfos(map[string]*state.ShardValidatorInfo{"hash": info})
	require.Same(t, info, status.drwaValidatorInfo["hash"])
	rejectMarshalOf(info)
	require.ErrorIs(t, boot.persistDRWABootstrapReplay(ordinary, nil, anchor), failure)
	require.ErrorContains(t, boot.persistDRWABootstrapReplay(ordinary, nil, anchor), "validator info hash=68617368")
	coreComponents.IntMarsh = &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) { return nil, failure }}
	require.ErrorIs(t, boot.commitDRWABootstrapReplay(ordinary, anchor), failure)
}

func TestQualX31ArchiveDoesNotCaptureValidatorInformationForOrdinaryBootstrap(t *testing.T) {
	boot, _, _, _ := x31FullDepthSource(t, 9, 7, 1, 0)
	guarded := boot.nodesConfigHandler.(*syncValidatorStatus)
	guarded.drwaValidatorInfo = nil
	guarded.captureDRWAReplayValidatorInfos(nil)
	require.Nil(t, guarded.drwaValidatorInfo)
	ordinary := &syncValidatorStatus{}
	ordinary.captureDRWAReplayValidatorInfos(map[string]*state.ShardValidatorInfo{
		"ordinary-hash": {PublicKey: []byte("ordinary validator")},
	})
	require.Nil(t, ordinary.drwaValidatorInfo)
}
