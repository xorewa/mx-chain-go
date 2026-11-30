package processing

import (
	"bytes"
	"context"
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/keyValStorage"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data/block"
	outportcore "github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/outport"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	factoryMocks "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/multiversx/mx-chain-go/testscommon/genesisMocks"
	outportMocks "github.com/multiversx/mx-chain-go/testscommon/outport"
	stateMocks "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
	"math/big"
	"testing"
)

type z4BroadOrdinaryStatus struct {
	factory.StatusComponentsHolder
	driver outport.OutportHandler
}

func (s *z4BroadOrdinaryStatus) OutportHandler() outport.OutportHandler { return s.driver }

type z4BroadOrdinaryBootstrap struct {
	factory.BootstrapComponentsHolder
	coordinator sharding.Coordinator
}

func (b *z4BroadOrdinaryBootstrap) ShardCoordinator() sharding.Coordinator { return b.coordinator }

type z4BroadOrdinaryOutport struct {
	*outportMocks.OutportStub
	saved []*outportcore.Accounts
}

func (o *z4BroadOrdinaryOutport) SaveAccounts(a *outportcore.Accounts) { o.saved = append(o.saved, a) }

func TestQualSP218Z4BroadOrdinaryGenesisAccountExport(t *testing.T) {
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	marshaller := &marshal.GogoProtoMarshalizer{}
	root := []byte("ordinary genesis root")
	addrOne, addrTwo := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)
	accountOne := &accounts.UserAccountData{Address: addrOne, Balance: big.NewInt(17), Nonce: 2, DeveloperReward: big.NewInt(0)}
	accountTwo := &accounts.UserAccountData{Address: addrTwo, Balance: big.NewInt(31), Nonce: 5, DeveloperReward: big.NewInt(0)}
	rawOne, err := marshaller.Marshal(accountOne)
	require.NoError(t, err)
	rawTwo, err := marshaller.Marshal(accountTwo)
	require.NoError(t, err)
	sink := &z4BroadOrdinaryOutport{OutportStub: &outportMocks.OutportStub{HasDriversCalled: func() bool { return true }}}
	pcf := &processComponentsFactory{
		statusComponents:    &z4BroadOrdinaryStatus{driver: sink},
		bootstrapComponents: &z4BroadOrdinaryBootstrap{coordinator: mock.NewMultiShardsCoordinatorMock(2)},
		coreData: &factoryMocks.CoreComponentsHolderStub{
			InternalMarshalizerCalled:    func() marshal.Marshalizer { return marshaller },
			AddressPubKeyConverterCalled: func() core.PubkeyConverter { return converter },
			GenesisNodesSetupCalled: func() sharding.GenesisNodesSetupHandler {
				return &genesisMocks.NodesSetupStub{GetStartTimeCalled: func() int64 { return 123 }}
			},
			EnableEpochsHandlerCalled: func() common.EnableEpochsHandler { return enableEpochsHandlerMock.NewEnableEpochsHandlerStub() },
		},
		state: &factoryMocks.StateComponentsMock{Accounts: &stateMocks.AccountsStub{
			RootHashCalled: func() ([]byte, error) { return root, nil },
			GetAllLeavesCalled: func(ch *common.TrieIteratorChannels, _ context.Context, h []byte, _ common.TrieLeafParser) error {
				require.Equal(t, root, h)
				ch.LeavesChan <- keyValStorage.NewKeyValStorage(addrOne, rawOne)
				ch.LeavesChan <- keyValStorage.NewKeyValStorage(addrTwo, rawTwo)
				close(ch.LeavesChan)
				ch.ErrChan.Close()
				return nil
			},
		}},
	}
	result, err := pcf.indexAndReturnGenesisAccounts()
	require.NoError(t, err)
	require.Len(t, result, 2)
	textOne, err := converter.Encode(addrOne)
	require.NoError(t, err)
	textTwo, err := converter.Encode(addrTwo)
	require.NoError(t, err)
	require.Equal(t, "17", result[textOne].Balance)
	require.Equal(t, uint64(2), result[textOne].Nonce)
	require.True(t, result[textOne].AdditionalData.BalanceChanged)
	require.Equal(t, "31", result[textTwo].Balance)
	require.Equal(t, uint64(5), result[textTwo].Nonce)
	require.Len(t, sink.saved, 1)
	require.Equal(t, result, sink.saved[0].AlteredAccounts)
	require.Equal(t, uint64(123), sink.saved[0].BlockTimestamp)
	require.Equal(t, uint64(123000), sink.saved[0].BlockTimestampMs)
}

func TestQualSP218Z4BroadOrdinaryGenesisMiniBlockHeaders(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	h := blake2b.NewBlake2b()
	pcf := &processComponentsFactory{coreData: &factoryMocks.CoreComponentsHolderStub{
		InternalMarshalizerCalled: func() marshal.Marshalizer { return m },
		HasherCalled:              func() hashing.Hasher { return h },
	}}
	inputs := []*block.MiniBlock{
		{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{[]byte("ordinary first"), []byte("ordinary second")}},
		{Type: block.TxBlock, SenderShardID: 1, ReceiverShardID: 1, TxHashes: [][]byte{[]byte("ordinary third")}},
	}
	actual, err := pcf.createGenesisMiniBlockHandlers(inputs)
	require.NoError(t, err)
	require.Len(t, actual, 2)
	for i, header := range actual {
		expectedHash, err := core.CalculateHash(m, h, inputs[i])
		require.NoError(t, err)
		require.Equal(t, expectedHash, header.GetHash())
		require.Equal(t, inputs[i].SenderShardID, header.GetSenderShardID())
		require.Equal(t, inputs[i].ReceiverShardID, header.GetReceiverShardID())
		require.Equal(t, uint32(len(inputs[i].TxHashes)), header.GetTxCount())
		require.Equal(t, int32(block.Normal), header.GetProcessingType())
		require.Equal(t, int32(block.Final), header.GetConstructionState())
	}
}
