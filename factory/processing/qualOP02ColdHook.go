//go:build drwa_op02_qualification

package processing

import (
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	nonceConverter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage/disabled"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommonBuiltInFunctions "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
)

// op02ColdHook uses the actual native hook to own the single evaluated-header
// clock. Its unrelated VM collaborators are inert because OP02 does no VM
// execution. The accounts, chain, store, codec, flags and activation are the
// selected copied node's real components.
func op02ColdHook(accounts *state.AccountsDB, store dataRetriever.StorageService,
	chain data.ChainHandler, pubkey core.PubkeyConverter,
	mar marshal.Marshalizer, hash hashing.Hasher, flags common.EnableEpochsHandler,
	shards, shard uint32, enabled func(uint32, uint64) bool,
) (*hooks.BlockChainHookImpl, error) {
	coordinator, err := sharding.NewMultiShardCoordinator(shards, shard)
	if err != nil {
		return nil, err
	}
	return hooks.NewBlockChainHookImpl(hooks.ArgBlockChainHook{
		Accounts: accounts, PubkeyConv: pubkey, StorageService: store, BlockChain: chain,
		ShardCoordinator: coordinator, Marshalizer: mar, Hasher: hash,
		DRWAHeaderTimeEnabledAt: enabled,
		Uint64Converter:         nonceConverter.NewBigEndianConverter(),
		BuiltInFunctions:        vmcommonBuiltInFunctions.NewBuiltInFunctionContainer(),
		NFTStorageHandler:       &testscommon.SimpleNFTStorageHandlerStub{},
		GlobalSettingsHandler:   &testscommon.ESDTGlobalSettingsHandlerStub{},
		CompiledSCPool:          disabled.NewCache(), NilCompiledSCStore: true,
		EnableEpochsHandler: flags, EnableEpochs: config.EnableEpochs{},
		EpochNotifier:            forking.NewGenericEpochNotifier(),
		GasSchedule:              testscommon.NewGasScheduleNotifierMock(map[string]map[string]uint64{}),
		Counter:                  &testscommon.BlockChainHookCounterStub{},
		MissingTrieNodesNotifier: &testscommon.MissingTrieNodesNotifierStub{},
		EpochStartTrigger:        &testscommon.EpochStartTriggerStub{},
		RoundHandler:             &testscommon.RoundHandlerMock{},
	})
}
