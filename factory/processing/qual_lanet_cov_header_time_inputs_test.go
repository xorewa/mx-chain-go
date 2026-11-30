package processing

import (
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
)

// Lane T coverage (Contract §6): createVMFactoryShard's refusal at
// blockProcessorCreator.go L1474–1476 on 7e8b824dd5.
//
// Expected behaviour, fixed first: on a DRWA deployment the shard VM factory is
// created only with the per-header DRWA activation predicate (SP2-24,
// drwaHeaderTimeEnabledAt L1535–1547), which needs both native enable handlers.
// Without the epochs handler, or without the rounds handler, the factory is not
// created and the handler's own error is returned. A node without DRWA needs
// no predicate and is not refused for it.

func lanetCovCreateShardVM(pcf *processComponentsFactory) (process.VirtualMachinesContainerFactory, error) {
	user := integrationtests.CreateInMemoryShardAccountsDB()
	return pcf.createVMFactoryShard(user, &testscommon.MissingTrieNodesNotifierStub{}, vmBuiltins.NewBuiltInFunctionContainer(),
		&testscommon.ESDTTransferParserStub{}, &sync.RWMutex{}, pcf.config.SmartContractsStorage,
		&testscommon.SimpleNFTStorageHandlerStub{}, &testscommon.ESDTGlobalSettingsHandlerStub{}, &testscommon.EpochStartTriggerStub{})
}

func TestQualLanetCovCreateVMFactoryShardNeedsTheHeaderTimeInputs(t *testing.T) {
	store, peer := integrationtests.CreateInMemoryShardAccountsDB(), integrationtests.CreateInMemoryShardAccountsDB()

	t.Run("deployment without the epochs handler", func(t *testing.T) {
		pcf := qualSP225Factory(t, 0, true, store, peer)
		pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = nil
		factory, err := lanetCovCreateShardVM(pcf)
		require.ErrorIs(t, err, process.ErrNilEnableEpochsHandler)
		require.Nil(t, factory)
	})
	t.Run("deployment without the rounds handler", func(t *testing.T) {
		pcf := qualSP225Factory(t, 0, true, store, peer)
		pcf.coreData.(*factoryMock.CoreComponentsMock).EnableRoundsHandlerField = nil
		factory, err := lanetCovCreateShardVM(pcf)
		require.ErrorIs(t, err, process.ErrNilEnableRoundsHandler)
		require.Nil(t, factory)
	})
	t.Run("node without DRWA is not refused for the predicate inputs", func(t *testing.T) {
		pcf := qualSP225Factory(t, 0, false, store, peer)
		pcf.coreData.(*factoryMock.CoreComponentsMock).EnableRoundsHandlerField = nil
		enabledAt, err := pcf.drwaHeaderTimeEnabledAt()
		require.NoError(t, err)
		require.Nil(t, enabledAt)
	})
}

// Lane T coverage (Contract §6): the interceptor factories' refusal at
// processComponents.go L1968–1970 (shard) and L2029–2031 (meta) on 7e8b824dd5.
//
// Expected behaviour, fixed first: on a node with a configured DRWA deployment
// identity the interceptor containers are built only after the transaction pool
// has been given the native validation source (configureNativeValidationSource,
// L2044–2079). A pool that cannot carry it refuses the construction with
// vm.ErrDRWAExecution, and no container factory or header blacklist is returned.
func TestQualLanetCovInterceptorFactoriesRefuseAPoolWithoutTheValidationSource(t *testing.T) {
	store, peer := integrationtests.CreateInMemoryShardAccountsDB(), integrationtests.CreateInMemoryShardAccountsDB()
	for _, tc := range []struct {
		name  string
		shard uint32
		build func(pcf *processComponentsFactory) (process.InterceptorsContainerFactory, process.TimeCacher, error)
	}{
		{"shard", 0, func(pcf *processComponentsFactory) (process.InterceptorsContainerFactory, process.TimeCacher, error) {
			return pcf.newShardInterceptorContainerFactory(nil, nil, nil, nil, nil, nil, nil, nil, common.NormalOperation)
		}},
		{"meta", core.MetachainShardId, func(pcf *processComponentsFactory) (process.InterceptorsContainerFactory, process.TimeCacher, error) {
			return pcf.newMetaInterceptorContainerFactory(nil, nil, nil, nil, nil, nil, nil, nil, common.NormalOperation)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pcf := qualSP225Factory(t, tc.shard, true, store, peer)
			pcf.drwaDeploymentIdentity = &config.DRWADeploymentIdentityConfig{}
			pcf.network = &factoryMock.NetworkComponentsMock{}
			// The pool holder has no transaction pool: it cannot carry the source.
			pcf.data.(*factoryMock.DataComponentsMock).DataPool = &dataMock.PoolsHolderStub{}
			factory, blacklist, err := tc.build(pcf)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Nil(t, factory)
			require.Nil(t, blacklist)
		})
	}
}
