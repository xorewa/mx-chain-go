package bootstrap

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	epochStartMocks "github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks/epochStart"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/syncer"
	"github.com/stretchr/testify/require"
)

func TestQualX59RetainsSuccessfulDRWAValidatorInfoBody(t *testing.T) {
	args := getSyncValidatorStatusArgs()
	args.DRWAConfigured = true
	status, err := NewSyncValidatorStatus(args)
	require.NoError(t, err)
	peer := &block.MiniBlock{Type: block.PeerBlock}
	status.miniBlocksSyncer = &epochStartMocks.PendingMiniBlockSyncHandlerStub{
		GetMiniBlocksCalled: func() (map[string]*block.MiniBlock, error) {
			return map[string]*block.MiniBlock{"peer-hash": peer}, nil
		},
	}
	info := &state.ShardValidatorInfo{PublicKey: []byte("retained validator")}
	status.transactionsSyncer = &syncer.TransactionsSyncHandlerMock{
		GetValidatorsInfoCalled: func() (map[string]*state.ShardValidatorInfo, error) {
			return map[string]*state.ShardValidatorInfo{"info-hash": info}, nil
		},
	}
	status.enableEpochsHandler = &enableEpochsHandlerMock.EnableEpochsHandlerStub{
		IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, _ uint32) bool {
			return flag == common.RefactorPeersMiniBlocksFlag
		},
	}
	meta := &block.MetaBlock{Epoch: 6, MiniBlockHeaders: []block.MiniBlockHeader{{Type: block.PeerBlock, Hash: []byte("peer-hash")}}}
	_, peers, err := status.getPeerBlockBodyForMeta(meta)
	require.NoError(t, err)
	require.Equal(t, []*block.MiniBlock{peer}, peers)
	require.Same(t, info, status.drwaValidatorInfo["info-hash"])
}
