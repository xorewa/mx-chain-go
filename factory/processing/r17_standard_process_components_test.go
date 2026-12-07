package processing

import (
	"context"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/keyValStorage"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	outportCore "github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/genesisMocks"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	outportMock "github.com/multiversx/mx-chain-go/testscommon/outport"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
)

func TestR17StandardGenesisPersistence(t *testing.T) {
	failure := errors.New("genesis storage unavailable")
	for _, id := range []uint32{0, core.MetachainShardId} {
		t.Run(map[uint32]string{0: "shard", core.MetachainShardId: "meta"}[id], func(t *testing.T) {
			f := r17SelectionFactory(id)
			marshaller := &marshal.GogoProtoMarshalizer{}
			f.coreData = &factoryMock.CoreComponentsMock{IntMarsh: marshaller, Hash: &hashingMocks.HasherMock{}}
			var header data.HeaderHandler = &block.Header{ShardID: id, Nonce: 7}
			expectedUnits := []dataRetriever.UnitType{dataRetriever.BlockHeaderUnit, dataRetriever.GetHdrNonceHashDataUnit(id)}
			if id == core.MetachainShardId {
				header = &block.MetaBlock{Nonce: 7}
				expectedUnits = []dataRetriever.UnitType{dataRetriever.MetaBlockUnit, dataRetriever.MetaHdrNonceHashDataUnit}
			}
			hash := []byte("genesis hash")
			nonceKey := []byte("nonce key")
			headerBytes, err := marshaller.Marshal(header)
			require.NoError(t, err)

			var puts []dataRetriever.UnitType
			f.data = &factoryMock.DataComponentsMock{Storage: &storageMock.ChainStorerStub{
				PutCalled: func(unit dataRetriever.UnitType, key, value []byte) error {
					puts = append(puts, unit)
					if unit == expectedUnits[0] {
						require.Equal(t, hash, key)
						require.Equal(t, headerBytes, value)
					} else {
						require.Equal(t, nonceKey, key)
						require.Equal(t, hash, value)
					}
					return failure
				},
			}}
			// Header persistence is explicitly best effort; both writes must be attempted.
			require.NoError(t, f.saveGenesisHeaderToStorage(header, hash, nonceKey))
			require.Equal(t, expectedUnits, puts)

			f.coreData = &factoryMock.CoreComponentsMock{IntMarsh: &marshallerMock.MarshalizerStub{
				MarshalCalled: func(v interface{}) ([]byte, error) { require.Same(t, header, v); return nil, failure },
			}}
			puts = nil
			require.ErrorIs(t, f.saveGenesisHeaderToStorage(header, hash, nonceKey), failure)
			require.Empty(t, puts)
		})
	}
}

func TestR17StandardGenesisHeaderSelection(t *testing.T) {
	f := r17SelectionFactory(0)
	require.EqualError(t, f.setGenesisHeader(nil), "genesis block does not exist")
	require.EqualError(t, f.prepareGenesisBlock(nil), "genesis block does not exist")
	header := &block.Header{ShardID: 0, Nonce: 1}
	headers := map[uint32]data.HeaderHandler{0: header}
	failure := errors.New("cannot set genesis header")
	calls := 0
	f.data = &factoryMock.DataComponentsMock{Blkc: &testscommon.ChainHandlerStub{
		SetGenesisHeaderCalled: func(h data.HeaderHandler) error {
			require.Same(t, header, h)
			calls++
			return failure
		},
		SetGenesisHeaderHashCalled: func([]byte) { t.Fatal("failed genesis header must not publish hash") },
	}}
	f.coreData = &factoryMock.CoreComponentsMock{IntMarsh: &marshal.GogoProtoMarshalizer{}, Hash: &hashingMocks.HasherMock{}}
	require.ErrorIs(t, f.prepareGenesisBlock(headers), failure)
	require.Equal(t, 1, calls)

	f.coreData = &factoryMock.CoreComponentsMock{IntMarsh: &marshallerMock.MarshalizerStub{
		MarshalCalled: func(v interface{}) ([]byte, error) { require.Same(t, header, v); return nil, failure },
	}, Hash: &hashingMocks.HasherMock{}}
	require.ErrorIs(t, f.prepareGenesisBlock(headers), failure)
	require.Equal(t, 1, calls)
}

func TestR17StandardGenesisTransactionAndMiniblockStorage(t *testing.T) {
	f := r17SelectionFactory(0)
	failure := errors.New("genesis persistence failure")
	tx := &transaction.Transaction{Nonce: 1}
	mb := &block.MiniBlock{SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{[]byte("tx")}}
	txs := map[string]data.TransactionHandler{"tx": tx}
	cases := []struct {
		name  string
		run   func() error
		unit  dataRetriever.UnitType
		value interface{}
	}{
		{"transaction", func() error { return f.saveGenesisTxsToStorage(txs) }, dataRetriever.TransactionUnit, tx},
		{"miniblock", func() error { return f.saveGenesisMiniBlocksToStorage([]*block.MiniBlock{mb}) }, dataRetriever.MiniBlockUnit, mb},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, stop := range []int{1, 2, 3} {
				if tc.name == "transaction" && stop == 2 {
					continue
				} // transaction hash is already supplied
				writes, marshals := 0, 0
				h := &hashingMocks.HasherMock{}
				f.coreData = &factoryMock.CoreComponentsMock{Hash: h, IntMarsh: &marshallerMock.MarshalizerStub{
					MarshalCalled: func(v interface{}) ([]byte, error) {
						require.Same(t, tc.value, v)
						marshals++
						if stop == marshals {
							return nil, failure
						}
						return []byte("encoded"), nil
					},
				}}
				f.data = &factoryMock.DataComponentsMock{Storage: &storageMock.ChainStorerStub{
					PutCalled: func(unit dataRetriever.UnitType, key, value []byte) error {
						writes++
						require.Equal(t, tc.unit, unit)
						require.Equal(t, []byte("encoded"), value)
						if tc.name == "transaction" {
							require.Equal(t, []byte("tx"), key)
						} else {
							require.Equal(t, h.Compute("encoded"), key)
						}
						return failure
					},
				}}
				require.ErrorIs(t, tc.run(), failure)
				if stop < 3 {
					require.Zero(t, writes)
				} else {
					require.Equal(t, 1, writes)
				}
			}
		})
	}
}

func TestR17StandardGenesisMiniblockHashError(t *testing.T) {
	f := r17SelectionFactory(0)
	failure := errors.New("serialization failure")
	f.coreData = &factoryMock.CoreComponentsMock{
		Hash:     &hashingMocks.HasherMock{},
		IntMarsh: &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) { return nil, failure }},
	}
	handlers, err := f.createGenesisMiniBlockHandlers([]*block.MiniBlock{{SenderShardID: 0, ReceiverShardID: 1}})
	require.ErrorIs(t, err, failure)
	require.Nil(t, handlers)
}

type r17GenesisOutport struct {
	outportMock.OutportStub
	saved []*outportCore.Accounts
}

func (o *r17GenesisOutport) SaveAccounts(a *outportCore.Accounts) { o.saved = append(o.saved, a) }

func TestR17StandardGenesisAccountIndex(t *testing.T) {
	failure := errors.New("genesis index dependency unavailable")
	account := &accounts.UserAccountData{Address: []byte("ordinary account"), Nonce: 2, Balance: big.NewInt(17)}
	m := &marshal.GogoProtoMarshalizer{}
	value, err := m.Marshal(account)
	require.NoError(t, err)
	for _, stage := range []string{"no drivers", "root", "iterator", "encode", "iterator completion", "success"} {
		t.Run(stage, func(t *testing.T) {
			f := r17SelectionFactory(0)
			root := []byte("genesis root")
			port := &r17GenesisOutport{}
			port.HasDriversCalled = func() bool { return stage != "no drivers" }
			f.statusComponents = &mainFactoryMocks.StatusComponentsStub{Outport: port}
			rootCalls, iteratorCalls, encodes := 0, 0, 0
			f.state = &factoryMock.StateComponentsHolderStub{AccountsAdapterCalled: func() state.AccountsAdapter {
				return &stateMock.AccountsStub{
					RootHashCalled: func() ([]byte, error) {
						rootCalls++
						if stage == "root" {
							return nil, failure
						}
						return root, nil
					},
					GetAllLeavesCalled: func(ch *common.TrieIteratorChannels, _ context.Context, got []byte, _ common.TrieLeafParser) error {
						require.Equal(t, root, got)
						iteratorCalls++
						if stage == "iterator" {
							return failure
						}
						ch.LeavesChan <- keyValStorage.NewKeyValStorage([]byte("code"), []byte{0xff})
						ch.LeavesChan <- keyValStorage.NewKeyValStorage(account.Address, value)
						if stage == "iterator completion" {
							ch.ErrChan.WriteInChanNonBlocking(failure)
						}
						close(ch.LeavesChan)
						ch.ErrChan.Close()
						return nil
					},
				}
			}}
			f.coreData = &factoryMock.CoreComponentsMock{
				IntMarsh: m,
				AddrPubKeyConv: &testscommon.PubkeyConverterStub{EncodeCalled: func(addr []byte) (string, error) {
					require.Equal(t, account.Address, addr)
					encodes++
					if stage == "encode" {
						return "", failure
					}
					return "ordinary", nil
				}},
				NodesConfig:              &genesisMocks.NodesSetupStub{GetStartTimeCalled: func() int64 { return 7 }},
				EnableEpochsHandlerField: &enableEpochsHandlerMock.EnableEpochsHandlerStub{},
			}
			actual, err := f.indexAndReturnGenesisAccounts()
			if stage == "success" {
				require.NoError(t, err)
				require.Len(t, actual, 1)
				require.Equal(t, "17", actual["ordinary"].Balance)
				require.Equal(t, uint64(2), actual["ordinary"].Nonce)
				require.True(t, actual["ordinary"].AdditionalData.BalanceChanged)
				require.Len(t, port.saved, 1)
				require.Equal(t, actual, port.saved[0].AlteredAccounts)
			} else {
				if stage == "no drivers" {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, failure)
				}
				require.Empty(t, actual)
				require.Empty(t, port.saved)
			}
			switch stage {
			case "no drivers":
				require.Zero(t, rootCalls)
				require.Zero(t, iteratorCalls)
				require.Zero(t, encodes)
			case "root":
				require.Equal(t, 1, rootCalls)
				require.Zero(t, iteratorCalls)
				require.Zero(t, encodes)
			case "iterator":
				require.Equal(t, 1, iteratorCalls)
				require.Zero(t, encodes)
			default:
				require.Equal(t, 1, iteratorCalls)
				require.Equal(t, 1, encodes)
			}
		})
	}
}
