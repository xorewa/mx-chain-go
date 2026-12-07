package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	consensusMock "github.com/multiversx/mx-chain-go/consensus/mock"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/genesis"
	"github.com/multiversx/mx-chain-go/process"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	cacheMock "github.com/multiversx/mx-chain-go/testscommon/cache"
	poolMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/testscommon/txcachestubs"
)

type r17SelectionCache struct {
	cacheMock.CacherStub
	txcachestubs.TxCacheStub
}

func (c *r17SelectionCache) IsInterfaceNil() bool { return c == nil }

func r17SelectionFactory(id uint32) *processComponentsFactory {
	return &processComponentsFactory{
		bootstrapComponents: &mainFactoryMocks.BootstrapComponentsStub{
			ShCoordinator: &processMock.ShardCoordinatorStub{SelfIdCalled: func() uint32 { return id }},
		},
	}
}

func TestR17StandardAOTSelectionFactory(t *testing.T) {
	t.Run("metachain ignores configured selection", func(t *testing.T) {
		f := r17SelectionFactory(core.MetachainShardId)
		f.config.AOTSelection.Enabled = true
		selector, err := f.createAOTSelector(nil)
		require.NoError(t, err)
		result, found := selector.GetPreSelectedTransactions(1)
		require.Nil(t, result)
		require.False(t, found)
		require.NoError(t, selector.Close())
	})
	t.Run("shard checks its local transaction cache", func(t *testing.T) {
		f := r17SelectionFactory(0)
		f.config.AOTSelection.Enabled = true
		cacheID := process.ShardCacherIdentifier(0, 0)
		var selected storage.Cacher
		var calls int
		f.data = &factoryMock.DataComponentsMock{
			DataPool: &poolMock.PoolsHolderStub{TransactionsCalled: func() dataRetriever.ShardedDataCacherNotifier {
				return &testscommon.ShardedDataStub{ShardDataStoreCalled: func(id string) storage.Cacher {
					require.Equal(t, cacheID, id)
					calls++
					return selected
				}}
			}},
			Blkc: &testscommon.ChainHandlerStub{},
		}
		selector, err := f.createAOTSelector(nil)
		require.ErrorContains(t, err, "could not get transaction pool for shard 0")
		require.Nil(t, selector)
		selected = &cacheMock.CacherStub{}
		selector, err = f.createAOTSelector(nil)
		require.ErrorContains(t, err, "transaction pool is not a TxCache")
		require.Nil(t, selector)

		var installed common.AOTSelectionPreempter
		tc := &r17SelectionCache{}
		tc.SetAOTSelectionPreempterCalled = func(p common.AOTSelectionPreempter) { installed = p }
		selected = tc
		f.crypto = &factoryMock.CryptoComponentsMock{KeysHandlerField: &testscommon.KeysHandlerStub{}}
		f.state = &factoryMock.StateComponentsHolderStub{AccountsAdapterProposalCalled: func() state.AccountsAdapter {
			return &stateMock.AccountsStub{}
		}}
		f.coreData = &factoryMock.CoreComponentsMock{
			TxVersionCheckHandler: &testscommon.TxVersionCheckerStub{},
			EconomicsHandler:      &economicsmocks.EconomicsHandlerMock{},
		}
		f.nodeRedundancyHandler = &consensusMock.NodeRedundancyHandlerStub{}
		f.config.AOTSelection.CacheSize = 5
		txProcessor := &testscommon.TxProcessorStub{}
		selector, err = f.createAOTSelector(txProcessor)
		require.ErrorIs(t, err, process.ErrNilNodesCoordinator)
		require.Nil(t, selector)
		require.Nil(t, installed)
		f.nodesCoordinator = &shardingMocks.NodesCoordinatorStub{}
		selector, err = f.createAOTSelector(txProcessor)
		require.NoError(t, err)
		require.Same(t, selector, installed)
		result, found := selector.GetPreSelectedTransactions(1)
		require.Nil(t, result)
		require.False(t, found)
		require.NoError(t, selector.Close())
		require.Equal(t, 4, calls)
	})
}

func TestR17StandardBlockProcessorUnknownShard(t *testing.T) {
	f := r17SelectionFactory(2)
	bp, err := f.newBlockProcessor(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	require.EqualError(t, err, "could not create block processor")
	require.Nil(t, bp)
}

func TestR17StandardBuiltinAddressConfiguration(t *testing.T) {
	invalid := errors.New("invalid configured address")
	for _, crawler := range []bool{true, false} {
		t.Run(map[bool]string{true: "crawler", false: "DNSv2"}[crawler], func(t *testing.T) {
			f := &processComponentsFactory{}
			var seen []string
			f.coreData = &factoryMock.CoreComponentsMock{AddrPubKeyConv: &testscommon.PubkeyConverterStub{
				DecodeCalled: func(s string) ([]byte, error) {
					seen = append(seen, s)
					return nil, invalid
				},
			}}
			if crawler {
				f.config.BuiltInFunctions.AutomaticCrawlerAddresses = []string{"crawler"}
			} else {
				f.config.BuiltInFunctions.DNSV2Addresses = []string{"dns"}
			}
			container, err := f.createBuiltInFunctionContainer(nil, nil)
			require.ErrorIs(t, err, invalid)
			require.Nil(t, container)
			require.Len(t, seen, 1)
		})
	}
}

func TestR17StandardBlockProcessorAddressError(t *testing.T) {
	failure := errors.New("address configuration unavailable")
	for _, id := range []uint32{0, core.MetachainShardId} {
		t.Run(map[uint32]string{0: "shard", core.MetachainShardId: "meta"}[id], func(t *testing.T) {
			f := r17SelectionFactory(id)
			f.coreData = &factoryMock.CoreComponentsMock{
				IntMarsh: &marshal.GogoProtoMarshalizer{},
				AddrPubKeyConv: &testscommon.PubkeyConverterStub{DecodeCalled: func(s string) ([]byte, error) {
					require.Equal(t, "crawler", s)
					return nil, failure
				}},
			}
			f.smartContractParser = &factoryMock.SmartContractParserStub{}
			f.state = &factoryMock.StateComponentsHolderStub{}
			f.config.BuiltInFunctions.AutomaticCrawlerAddresses = []string{"crawler"}
			bp, err := f.newBlockProcessor(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
			require.ErrorIs(t, err, failure)
			require.Nil(t, bp)
		})
	}
}

func TestR17StandardBlockProcessorParserError(t *testing.T) {
	f := r17SelectionFactory(0)
	f.coreData = &factoryMock.CoreComponentsMock{}
	failure := errors.New("genesis DNS source unavailable")
	f.smartContractParser = &factoryMock.SmartContractParserStub{GetDeployedSCAddressesCalled: func(scType string) (map[string]struct{}, error) {
		require.Equal(t, genesis.DNSType, scType)
		return nil, failure
	}}
	call := func() (*blockProcessorAndVmFactories, error) {
		return f.newBlockProcessor(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	}
	bp, err := call()
	require.Error(t, err)
	require.NotErrorIs(t, err, failure)
	require.Nil(t, bp)
	f.coreData = &factoryMock.CoreComponentsMock{IntMarsh: &marshal.GogoProtoMarshalizer{}}
	bp, err = call()
	require.ErrorIs(t, err, failure)
	require.Nil(t, bp)
}

type r17DebuggerSetter struct{ set func(process.Debugger) error }

func (s *r17DebuggerSetter) SetProcessDebugger(d process.Debugger) error { return s.set(d) }

func TestR17StandardProcessDebugger(t *testing.T) {
	f := &processComponentsFactory{}
	failure := errors.New("cannot install debugger")
	calls := 0
	setter := &r17DebuggerSetter{set: func(d process.Debugger) error {
		require.NotNil(t, d)
		calls++
		return failure
	}}
	err := f.attachProcessDebugger(setter, config.ProcessDebugConfig{Enabled: true, PollingTimeInSeconds: 0})
	require.ErrorContains(t, err, "PollingTimeInSeconds")
	require.Zero(t, calls)
	require.ErrorIs(t, f.attachProcessDebugger(setter, config.ProcessDebugConfig{}), failure)
	require.Equal(t, 1, calls)
}
