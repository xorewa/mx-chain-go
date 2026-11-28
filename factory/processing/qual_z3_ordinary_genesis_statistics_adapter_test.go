package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	integrationMock "github.com/multiversx/mx-chain-go/integrationTests/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/genericMocks"
	"github.com/multiversx/mx-chain-go/testscommon/genesisMocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

type qualZ3GenesisHeaderAdapter struct {
	*block.MetaBlock
	set func([]byte) error
}

func (header *qualZ3GenesisHeaderAdapter) SetValidatorStatsRootHash(hash []byte) error {
	return header.set(hash)
}

func TestQualZ3OrdinaryGenesisStatisticsAdapter(t *testing.T) {
	readError := errors.New("synthetic statistics reader error")
	setError := errors.New("synthetic header setter error")
	for _, tc := range []struct {
		name     string
		readErr  error
		writeErr error
		wantErr  error
	}{
		{name: "statistics read", readErr: readError, wantErr: readError},
		{name: "header value setter", writeErr: setError, wantErr: setError},
		{name: "ordinary successful header"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var commits, reads, writes int
			expectedRoot := []byte{0x11, 0x22, 0x33}
			header := &qualZ3GenesisHeaderAdapter{MetaBlock: &block.MetaBlock{Nonce: 7, Round: 9}}
			header.set = func(hash []byte) error {
				writes++
				require.Equal(t, expectedRoot, hash)
				if tc.writeErr != nil {
					return tc.writeErr
				}
				return header.MetaBlock.SetValidatorStatsRootHash(hash)
			}
			// The peer adapter is entirely synthetic. There are no validators
			// or database writes; the constructor's empty commit is just a callback.
			peer := &stateMock.AccountsStub{
				CommitCalled: func() ([]byte, error) {
					commits++
					return nil, nil
				},
				RootHashCalled: func() ([]byte, error) {
					reads++
					return expectedRoot, tc.readErr
				},
			}
			f := &processComponentsFactory{
				config:           config.Config{GeneralSettings: config.GeneralSettingsConfig{MaxComputableRounds: 1}},
				nodesCoordinator: &shardingMocks.NodesCoordinatorStub{},
				bootstrapComponents: &mainFactoryMocks.BootstrapComponentsStub{
					ShCoordinator: &testscommon.ShardsCoordinatorMock{CurrentShard: core.MetachainShardId},
				},
				data: &integrationMock.DataComponentsStub{
					BlockChain: &testscommon.ChainHandlerStub{
						SetGenesisHeaderCalled: func(h data.HeaderHandler) error {
							require.Same(t, header, h)
							return nil
						},
						GetGenesisHeaderCalled: func() data.HeaderHandler { return header },
					},
					DataPool: dataRetriever.NewPoolsHolderMock(),
					Store:    genericMocks.NewChainStorerMock(0),
				},
				state: &factoryMock.StateComponentsHolderStub{
					PeerAccountsCalled: func() state.AccountsAdapter { return peer },
				},
				coreData: &factoryMock.CoreComponentsMock{
					IntMarsh:                   &marshal.GogoProtoMarshalizer{},
					ValPubKeyConv:              &testscommon.PubkeyConverterMock{},
					NodesConfig:                &genesisMocks.NodesSetupStub{},
					EconomicsHandler:           &economicsmocks.EconomicsHandlerMock{},
					RatingHandler:              &testscommon.RaterMock{},
					EnableEpochsHandlerField:   &enableEpochsHandlerMock.EnableEpochsHandlerStub{},
					ProcessConfigsHandlerField: testscommon.GetDefaultProcessConfigsHandler(),
				},
			}
			meta, stats, err := f.finalizeGenesisHeaders(map[uint32]data.HeaderHandler{core.MetachainShardId: header})
			require.Equal(t, 1, commits)
			require.Equal(t, 1, reads)
			if tc.readErr != nil {
				require.Zero(t, writes)
			} else {
				require.Equal(t, 1, writes)
			}
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.Nil(t, meta)
				require.Nil(t, stats)
				require.Empty(t, header.GetValidatorStatsRootHash())
				return
			}
			require.NoError(t, err)
			require.Same(t, header, meta)
			require.NotNil(t, stats)
			require.Equal(t, expectedRoot, header.GetValidatorStatsRootHash())
			require.Equal(t, uint64(7), header.GetNonce())
			require.Equal(t, uint64(9), header.GetRound())
		})
	}
}
