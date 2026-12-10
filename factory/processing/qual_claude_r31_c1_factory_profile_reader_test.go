package processing

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-go/common/disabled"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/blockInfoProviders"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Round-31 C1 regression test for the factory binding of the INITIAL
// active-profile reader. Construction only: no native proof, ACK, service
// listener or network is used.

// qualR31C1NativeHistoryFactory is the classified "native-history" factory
// of TestQualF3SP222RegistrationAckSelectionFactoryBinding: an original
// database path, a classified overlay and an ordinary native genesis.
func qualR31C1NativeHistoryFactory(t *testing.T, shard uint32) (*processComponentsFactory, *state.AccountsDB, []process.ForkDetector) {
	t.Helper()
	return qualR31C1NativeHistoryFactoryOnAccounts(t, shard, qualSP225GenesisStore(t))
}

func qualR31C1NativeHistoryFactoryOnAccounts(t *testing.T, shard uint32, accounts *state.AccountsDB) (*processComponentsFactory, *state.AccountsDB, []process.ForkDetector) {
	t.Helper()
	pcf, _ := qualSP222Factory(t)
	effective := qualS1EffectiveConfigs(t)
	pcf.config.GeneralSettings = effective.GeneralConfig.GeneralSettings
	coordinator, err := sharding.NewMultiShardCoordinator(3, shard)
	require.NoError(t, err)
	pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: coordinator}
	pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	pcf.coreData.(*factoryMock.CoreComponentsMock).FieldsSizeCheckerField = qualF2R1SizeChecker(t, pcf)
	pcf.coreData.(*factoryMock.CoreComponentsMock).UInt64ByteSliceConv = converter.NewBigEndianConverter()
	pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
	raw := []byte("DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n")
	path := filepath.Join(t.TempDir(), "drwa.toml")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	pcf.drwaConfigurationCandidate, err = factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(effective, path, sha256.Sum256(raw), int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
	require.NoError(t, err)
	pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	pcf.drwaDeploymentIdentity = &config.DRWADeploymentIdentityConfig{DB: qualEvidenceDBConfig()}
	pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: t.TempDir(), Minimum: config.DRWAMinimumGenesis{MaxEverTokens: 8}, Limits: config.DRWAInitialProgrammeLimits{
		RecordBytes: 4096, AggregateBytes: 1 << 16, Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10,
	}}
	service := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
	dataOwner := pcf.data.(*factoryMock.DataComponentsMock)
	dataOwner.Storage = service
	var chain data.ChainHandler
	if shard == core.MetachainShardId {
		chain, err = blockchain.NewMetaChain(disabled.NewAppStatusHandler())
	} else {
		chain, err = blockchain.NewBlockChain(disabled.NewAppStatusHandler())
	}
	require.NoError(t, err)
	dataOwner.Blkc = chain
	root, err := accounts.RootHash()
	require.NoError(t, err)
	var genesis data.HeaderHandler = &block.Header{ShardID: shard, RootHash: root, ChainID: []byte(pcf.coreData.ChainID())}
	if shard == core.MetachainShardId {
		genesis = &block.MetaBlock{RootHash: root, ChainID: []byte(pcf.coreData.ChainID())}
	}
	require.NoError(t, chain.SetGenesisHeader(genesis))
	digest, err := core.CalculateHash(pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), genesis)
	require.NoError(t, err)
	chain.SetGenesisHeaderHash(digest)
	provider, err := blockInfoProviders.NewFinalBlockInfo(chain)
	require.NoError(t, err)
	wrapper, err := state.NewAccountsDBApi(accounts, provider)
	require.NoError(t, err)
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{FinalStateAccountsWrapper: wrapper, CurrentStateAccountsWrapper: wrapper, HistoricalStateAccountsWrapper: wrapper})
	require.NoError(t, err)
	pcf.state = &factoryMock.StateComponentsHolderStub{AccountsAdapterCalled: func() state.AccountsAdapter { return accounts }, AccountsRepositoryCalled: func() state.AccountsRepository { return repo }}
	var settled []process.ForkDetector
	if shard != core.MetachainShardId {
		builtIns := vmBuiltins.NewBuiltInFunctionContainer()
		_, err = pcf.installDRWAShardRegistry(accounts, builtIns)
		require.NoError(t, err)
		settled = append(settled, &processMocks.ForkDetectorStub{GetHighestSettledBlockInfoCalled: func() (uint64, []byte) { return 0, nil }})
	}
	return pcf, accounts, settled
}

// C1-148 (drwaFinalityImport.go:360-361): when the classified factory opens
// the original native history source, it binds that same source's INITIAL
// active-profile reader, on the metachain and on a shard.
func TestQualClaudeR31C1FactoryBindsInitialProfileReader(t *testing.T) {
	for _, shard := range []uint32{core.MetachainShardId, 1} {
		name := "shard"
		if shard == core.MetachainShardId {
			name = "meta"
		}
		t.Run(name, func(t *testing.T) {
			pcf, accounts, settled := qualR31C1NativeHistoryFactory(t, shard)
			before, err := accounts.RootHash()
			require.NoError(t, err)
			require.Nil(t, pcf.drwaInitialProfileConstruction.source.Load())
			owner, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, settled...)
			require.NoError(t, err)
			require.NotNil(t, owner)
			var source *drwaFinalityEvidence
			if shard == core.MetachainShardId {
				source = owner.(*drwaMetaFinalityImport).FinalityImport.EvidenceRetention().(*drwaFinalityEvidence)
			} else {
				source = owner.(*drwa.FinalityImport).EvidenceRetention().(*drwaFinalityEvidence)
			}
			require.NotNil(t, source.history)
			require.NotNil(t, source.initialActiveProfile, "the original source's INITIAL reader is bound")
			require.NotNil(t, source.initialProfilePermitted)
			require.True(t, source.initialProfilePermitted())
			require.Same(t, source, pcf.drwaInitialProfileConstruction.source.Load())
			require.True(t, pcf.initialProfilePermitted())
			after, err := accounts.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Zero(t, accounts.JournalLen())
		})
	}
}
