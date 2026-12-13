package processing

import (
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	genesisMock "github.com/multiversx/mx-chain-go/genesis/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	stateFactory "github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/storage"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks"
	commonMocks "github.com/multiversx/mx-chain-go/testscommon/common"
	"github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/genesisMocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

// This test exercises native persistence and the upstream later-epoch
// constructor. The rooted comparison headers are component fixtures.
func TestFresh21PersistedGenesisPreparationPreservesNativeStorage(t *testing.T) {
	for _, role := range []struct {
		name string
		id   uint32
	}{
		{"shard", 1},
		{"meta", core.MetachainShardId},
	} {
		for _, layout := range []struct {
			name string
			auto bool
		}{
			{"legacy", false},
			{"autoBalanced", true},
		} {
			t.Run(role.name+"/"+layout.name, func(t *testing.T) {
				accounts := fresh21ProvenanceAccounts(t, layout.auto)
				root, err := accounts.RootHash()
				require.NoError(t, err)
				pcf, _, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, role.id, accounts)
				dataOwner := pcf.data.(*factoryMock.DataComponentsMock)
				mar, hasher := pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher()
				nonce := pcf.coreData.Uint64ByteSliceConverter()
				pcf.genesisNonce, pcf.genesisRound = 7, 11
				headerUnit := dataRetriever.GetHeadersDataUnit(role.id)
				nonceUnit := dataRetriever.GetHdrNonceHashDataUnit(role.id)
				nativeConfig, err := common.LoadMainConfig("../../cmd/node/config/config.toml")
				require.NoError(t, err)
				nonceConfig := nativeConfig.ShardHdrNonceHashStorage
				if role.id == core.MetachainShardId {
					nonceConfig = nativeConfig.MetaHdrNonceHashStorage
				}
				slot := nonce.ToByteSlice(pcf.genesisNonce)
				original := dataOwner.Blockchain().GetGenesisHeader()
				require.NoError(t, original.SetNonce(pcf.genesisNonce))
				require.NoError(t, original.SetRound(pcf.genesisRound))
				originalRaw, err := mar.Marshal(original)
				require.NoError(t, err)
				originalHash := hasher.Compute(string(originalRaw))
				require.Equal(t, root, original.GetRootHash())
				startup := pcf.drwaInitialProgrammeStartup
				openStore := func(t *testing.T, dir string, epoch uint32) *dataRetriever.ChainStorer {
					t.Helper()
					service := dataRetriever.NewChainStorer()
					headers, _ := qualEvidenceNativeStorer(t, dir, headerUnit, epoch)
					service.AddStorer(headerUnit, headers)
					db := storageFactory.GetDBFromConfig(nonceConfig.DB)
					db.FilePath = filepath.Join(dir, nonceConfig.DB.FilePath)
					persister, err := storageFactory.NewPersisterFactory(nonceConfig.DB)
					require.NoError(t, err)
					index, err := storageunit.NewStorageUnitFromConf(storageFactory.GetCacherFromConfig(nonceConfig.Cache), db, persister)
					require.NoError(t, err)
					service.AddStorer(nonceUnit, index)
					service.SetEpochForPutOperation(epoch)
					dataOwner.Storage = service
					return service
				}
				readback := func(t *testing.T, service *dataRetriever.ChainStorer, hash, raw []byte) {
					t.Helper()
					index, err := service.Get(nonceUnit, slot)
					require.NoError(t, err)
					require.Equal(t, hash, index)
					actual, err := service.Get(headerUnit, hash)
					require.NoError(t, err)
					require.Equal(t, raw, actual)
				}
				for _, mode := range []struct {
					name      string
					retained  bool
					persisted bool
				}{
					{"retained-original", true, true},
					{"absent-original", false, true},
					{"ordinary-later-epoch", true, false},
				} {
					t.Run(mode.name, func(t *testing.T) {
						dir := t.TempDir()
						if mode.retained {
							// The original write runs through the factory too.
							pcf.drwaInitialProgrammeStartup = startup
							startup.Persisted = false
							originalStore := openStore(t, dir, 0)
							require.NoError(t, pcf.prepareGenesisBlock(map[uint32]data.HeaderHandler{role.id: original}))
							readback(t, originalStore, originalHash, originalRaw)
							require.NoError(t, originalStore.CloseAll())
						}
						var chain data.ChainHandler
						var err error
						if role.id == core.MetachainShardId {
							chain, err = blockchain.NewMetaChain(statusHandler.NewNilStatusHandler())
						} else {
							chain, err = blockchain.NewBlockChain(statusHandler.NewNilStatusHandler())
						}
						require.NoError(t, err)
						dataOwner.Blkc = chain
						pcf.drwaInitialProgrammeStartup = nil
						if mode.persisted {
							pcf.drwaInitialProgrammeStartup = startup
							startup.Persisted = true
						}
						service := openStore(t, dir, 1)
						blocks := fresh21StorageTestLaterEpochHeaders(t, pcf, accounts)
						require.NoError(t, pcf.setGenesisHeader(blocks))
						require.NoError(t, pcf.prepareGenesisBlock(blocks))
						placeholder := chain.GetGenesisHeader()
						require.Empty(t, placeholder.GetRootHash())
						require.Equal(t, pcf.genesisNonce, placeholder.GetNonce())
						require.Equal(t, pcf.genesisRound, placeholder.GetRound())
						require.Equal(t, pcf.config.EpochStartConfig.GenesisEpoch, placeholder.GetEpoch())
						placeholderRaw, err := mar.Marshal(placeholder)
						require.NoError(t, err)
						placeholderHash := hasher.Compute(string(placeholderRaw))
						require.Equal(t, placeholderHash, chain.GetGenesisHeaderHash())
						require.NotEqual(t, originalHash, placeholderHash)
						require.NoError(t, service.CloseAll())

						service = openStore(t, dir, 1)
						t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
						if mode.persisted {
							if mode.retained {
								readback(t, service, originalHash, originalRaw)
							} else {
								require.ErrorIs(t, service.Has(nonceUnit, slot), storage.ErrKeyNotFound)
							}
							require.ErrorIs(t, service.Has(headerUnit, placeholderHash), storage.ErrKeyNotFound)
							source := &drwaFinalityEvidence{storage: service, marshaller: mar, hasher: hasher}
							source.history = newNativeAcceptedHistory(source, chain, &processMocks.HeaderValidatorMock{},
								pcf.bootstrapComponents.HeaderIntegrityVerifier(), nonce, pcf.drwaInitialHistoryIdentity,
								role.id, []byte(pcf.coreData.ChainID()), startup.Limits.AggregateBytes)
							require.Nil(t, source.history)
							require.ErrorIs(t, source.VerifyNativeInitialCanonicalHistory(drwa.NativeInitialPlaneBinding{}), drwa.ErrFinalityImport)
						} else {
							readback(t, service, placeholderHash, placeholderRaw)
						}
						gotRoot, err := accounts.RootHash()
						require.NoError(t, err)
						require.Equal(t, root, gotRoot)
						require.Zero(t, accounts.JournalLen())
					})
				}
			})
		}
	}
}

func fresh21StorageTestLaterEpochHeaders(t *testing.T, pcf *processComponentsFactory, accounts *state.AccountsDB) map[uint32]data.HeaderHandler {
	t.Helper()
	coreData := pcf.coreData.(*factoryMock.CoreComponentsMock)
	coreData.AddrPubKeyConv = testscommon.NewPubkeyConverterMock(32)
	coreData.NodesConfig = &genesisMocks.NodesSetupStub{GetStartTimeCalled: func() int64 { return 123456 }}
	coreData.EconomicsHandler = &economicsmocks.EconomicsHandlerMock{}
	bootstrap := pcf.bootstrapComponents
	pcf.bootstrapComponents = &mainFactoryMocks.BootstrapComponentsStub{
		ShCoordinator: bootstrap.ShardCoordinator(), HdrIntegrityVerifier: bootstrap.HeaderIntegrityVerifier(),
		BootstrapParams: &bootstrapMocks.BootstrapParamsHandlerMock{EpochCalled: func() uint32 { return 1 }},
	}
	holder := pcf.state.(*factoryMock.StateComponentsHolderStub)
	holder.AccountsAdapterProposalCalled = func() state.AccountsAdapter { return accounts }
	holder.TrieStorageManagersCalled = func() map[string]common.StorageManager { return map[string]common.StorageManager{} }
	pcf.crypto = &factoryMock.CryptoComponentsMock{}
	pcf.accountsParser = &genesisMock.AccountsParserStub{}
	pcf.smartContractParser = &genesisMock.SmartContractParserStub{}
	pcf.systemSCConfig = &config.SystemSmartContractsConfig{StakingSystemSCConfig: config.StakingSystemSCConfig{GenesisNodePrice: "1"}}
	pcf.historyRepo = &dblookupext.HistoryRepositoryStub{}
	pcf.txExecutionOrderHandler = &commonMocks.TxExecutionOrderHandlerStub{}
	blocks, _, err := pcf.generateGenesisHeadersAndApplyInitialBalances()
	require.NoError(t, err)
	require.Len(t, blocks, int(bootstrap.ShardCoordinator().NumberOfShards())+1)
	return blocks
}

func fresh21ProvenanceAccounts(t *testing.T, auto bool) *state.AccountsDB {
	t.Helper()
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	if auto {
		flags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.AutoBalanceDataTriesFlag)
	}
	storer, _ := qualEvidenceNativeStorer(t, t.TempDir(), dataRetriever.UserAccountsUnit, 0)
	args := storageMock.GetStorageManagerArgs()
	args.MainStorer, args.Marshalizer, args.Hasher = storer, mar, hash
	manager, err := trie.NewTrieStorageManager(args)
	require.NoError(t, err)
	tr, err := trie.NewTrie(manager, mar, hash, flags, 5)
	require.NoError(t, err)
	collector := stateDisabled.NewDisabledStateAccessesCollector()
	creator, err := stateFactory.NewAccountCreator(stateFactory.ArgsAccountCreator{Hasher: hash, Marshaller: mar, EnableEpochsHandler: flags, StateAccessesCollector: collector})
	require.NoError(t, err)
	db, err := state.NewAccountsDB(state.ArgsAccountsDB{Trie: tr, Hasher: hash, Marshaller: mar, AccountFactory: creator,
		StoragePruningManager: pruningDisabled.NewDisabledStoragePruningManager(), AddressConverter: &testscommon.PubkeyConverterMock{},
		SnapshotsManager: stateDisabled.NewDisabledSnapshotsManager(), StateAccessesCollector: collector})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()); require.NoError(t, manager.Close()) })
	user, err := db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, user.(state.UserAccountHandler).SaveKeyValue([]byte("fixture"), []byte("value")))
	require.NoError(t, db.SaveAccount(user))
	_, err = db.Commit()
	require.NoError(t, err)
	user, err = db.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	key, version := []byte("fixture"), uint32(core.NotSpecified)
	if auto {
		key, version = hash.Compute(string(key)), uint32(core.AutoBalanceEnabled)
	}
	_, _, actualVersion, err := user.(state.UserAccountHandler).DataTrie().(common.Trie).GetWithVersion(key)
	require.NoError(t, err)
	require.Equal(t, version, actualVersion)
	return db
}
