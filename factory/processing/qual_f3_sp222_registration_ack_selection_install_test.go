package processing

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strconv"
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

// The installed selector is classified and bound to the native owner, real
// native chain and AccountsDB final repository. The cold-storage cases also
// exercise the local settlement hook on native writer bytes.
func TestQualF3SP222RegistrationAckSelectionFactoryBinding(t *testing.T) {
	for _, shard := range []uint32{core.MetachainShardId, 1} {
		for _, absent := range []string{"none", "original-observer", "original-observer-without-cap", "state", "chain", "repository", "native-history", "missing-selected-history", "cold-unpruned", "cold-full-history"} {
			cold := absent == "cold-unpruned" || absent == "cold-full-history"
			if (cold || absent == "original-observer-without-cap") && shard != core.MetachainShardId {
				continue
			}
			side := "shard"
			if shard == core.MetachainShardId {
				side = "meta"
			}
			t.Run(side+"/"+absent, func(t *testing.T) {
				pcf, _ := qualSP222Factory(t)
				effective := qualS1EffectiveConfigs(t)
				pcf.config.GeneralSettings = effective.GeneralConfig.GeneralSettings
				coordinator, err := sharding.NewMultiShardCoordinator(3, shard)
				require.NoError(t, err)
				pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: coordinator}
				pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
				pcf.coreData.(*factoryMock.CoreComponentsMock).FieldsSizeCheckerField = qualF2R1SizeChecker(t, pcf)
				pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
				raw := []byte("DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n")
				path := filepath.Join(t.TempDir(), "drwa.toml")
				require.NoError(t, os.WriteFile(path, raw, 0600))
				pcf.drwaConfigurationCandidate, err = factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(effective, path, sha256.Sum256(raw), int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
				require.NoError(t, err)
				pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
				pcf.drwaDeploymentIdentity = &config.DRWADeploymentIdentityConfig{DB: qualEvidenceDBConfig()}
				database := t.TempDir()
				if cold || absent == "original-observer" || absent == "original-observer-without-cap" {
					role := "observer3"
					if shard != core.MetachainShardId {
						role = "observer" + strconv.FormatUint(uint64(shard), 10)
					}
					database = filepath.Join(database, role, "db", "local-testnet")
					require.NoError(t, os.MkdirAll(database, 0700))
				}
				pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: database, Minimum: config.DRWAMinimumGenesis{MaxEverTokens: 8}, Limits: config.DRWAInitialProgrammeLimits{
					RecordBytes: 4096, AggregateBytes: 1 << 16, Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10,
				}}
				if absent == "missing-selected-history" {
					pcf.drwaInitialProgrammeStartup.RecordDigest = [32]byte{1}
					pcf.drwaInitialProgrammeStartup.Limits.AggregateBytes = 8192
				}
				if absent == "original-observer-without-cap" {
					pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens = 0
				}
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
				accounts := qualSP225GenesisStore(t)
				before, err := accounts.RootHash()
				require.NoError(t, err)
				if absent == "native-history" {
					// Ordinary constructor fixture, not an admitted genesis or
					// original success proof. The exact classified factory must
					// bind its detached callback to this same native owner.
					pcf.coreData.(*factoryMock.CoreComponentsMock).UInt64ByteSliceConv = converter.NewBigEndianConverter()
					var genesis data.HeaderHandler = &block.Header{ShardID: shard, RootHash: before, ChainID: []byte(pcf.coreData.ChainID())}
					if shard == core.MetachainShardId {
						genesis = &block.MetaBlock{RootHash: before, ChainID: []byte(pcf.coreData.ChainID())}
					}
					require.NoError(t, chain.SetGenesisHeader(genesis))
					digest, e := core.CalculateHash(pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), genesis)
					require.NoError(t, e)
					chain.SetGenesisHeaderHash(digest)
				}
				provider, err := blockInfoProviders.NewFinalBlockInfo(chain)
				require.NoError(t, err)
				wrapper, err := state.NewAccountsDBApi(accounts, provider)
				require.NoError(t, err)
				repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{FinalStateAccountsWrapper: wrapper, CurrentStateAccountsWrapper: wrapper, HistoricalStateAccountsWrapper: wrapper})
				require.NoError(t, err)
				stateHolder := &factoryMock.StateComponentsHolderStub{AccountsAdapterCalled: func() state.AccountsAdapter { return accounts }, AccountsRepositoryCalled: func() state.AccountsRepository { return repo }}
				pcf.state = stateHolder
				if shard != core.MetachainShardId {
					builtIns := vmBuiltins.NewBuiltInFunctionContainer()
					_, err = pcf.installDRWAShardRegistry(accounts, builtIns)
					require.NoError(t, err)
					require.Same(t, drwaAdminEffectFunctionOf(builtIns), pcf.drwaAdminEffectDestination)
				}
				switch absent {
				case "state":
					pcf.state = nil
				case "chain":
					dataOwner.Blkc = nil
				case "repository":
					stateHolder.AccountsRepositoryCalled = func() state.AccountsRepository { return nil }
				}
				// The factory can have no more than one original settled owner.
				if absent == "none" {
					invalid, e := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, &processMocks.ForkDetectorStub{}, &processMocks.ForkDetectorStub{})
					require.ErrorIs(t, e, drwa.ErrFinalityImport)
					require.Nil(t, invalid)
				}
				var settled []process.ForkDetector
				if absent == "native-history" && shard != core.MetachainShardId {
					settled = append(settled, &processMocks.ForkDetectorStub{GetHighestSettledBlockInfoCalled: func() (uint64, []byte) { return 0, nil }})
				}
				owner, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, settled...)
				if absent == "missing-selected-history" {
					require.ErrorIs(t, err, errNativeWindowSelectionMissing)
					require.Nil(t, owner)
					require.NoDirExists(t, filepath.Join(database, dataRetriever.DRWAFinalityEvidenceRetentionUnit.String()))
					return
				}
				if !cold && absent != "none" && absent != "original-observer" && absent != "native-history" {
					require.Error(t, err)
					require.Nil(t, owner)
				} else {
					require.NoError(t, err)
					require.NotNil(t, owner)
					retentionOwner, ok := owner.(interface {
						NativeWindowRetention() process.DRWANativeWindowRetention
					})
					require.True(t, ok)
					require.NotNil(t, retentionOwner.NativeWindowRetention())
					if shard == core.MetachainShardId {
						require.NotNil(t, owner.(*drwaMetaFinalityImport).ackSelection)
						if absent == "native-history" {
							source := owner.(*drwaMetaFinalityImport).FinalityImport.EvidenceRetention().(*drwaFinalityEvidence)
							require.NotNil(t, source.history)
							require.NotNil(t, source.initialMetaHistoryData)
							require.ErrorIs(t, source.VerifyNativeInitialPlaneHistory(drwa.NativeInitialPlaneBinding{Shard: shard}), drwa.ErrFinalityImport)
						}
						if cold || absent == "original-observer" {
							require.NotNil(t, owner.(*drwaMetaFinalityImport).ackWitness)
						} else {
							require.Nil(t, owner.(*drwaMetaFinalityImport).ackWitness)
						}
					} else {
						require.NotNil(t, pcf.drwaShardAckSelection)
						if absent == "original-observer" {
							// Local construction alone does not confer a live
							// owning-shard principal or first source.
							selected, e := pcf.drwaShardAckSelection.SelectRetained(context.Background(), nil, nil)
							require.ErrorIs(t, e, drwa.ErrRegistrationAckUnavailable)
							require.Equal(t, drwa.RegistrationAckShardTarget{}, selected)
							source := owner.(*drwa.FinalityImport).EvidenceRetention().(*drwaFinalityEvidence)
							refs, e := source.RegistrationAckReferences()
							require.NoError(t, e)
							require.Empty(t, refs)
							require.ErrorIs(t, source.RetainRegistrationAck(&drwa.RegistrationAckRetainedSelection{}), drwa.ErrFinalityImport)
							refs, e = source.RegistrationAckReferences()
							require.NoError(t, e)
							require.Empty(t, refs)
						}
						if absent == "native-history" {
							source := owner.(*drwa.FinalityImport).EvidenceRetention().(*drwaFinalityEvidence)
							require.NotNil(t, source.history)
							require.NotNil(t, source.history.localActivation)
							require.NotNil(t, source.history.registrationSettledHead)
							settledNonce, settledHash := source.history.registrationSettledHead()
							require.Zero(t, settledNonce)
							require.Nil(t, settledHash)
							active, e := source.history.localActivation(0, 0)
							require.NoError(t, e)
							require.False(t, active)
							require.NotNil(t, source.holderSuccessData)
							require.Nil(t, source.initialMetaHistoryData)
							full, installed := any(source).(drwa.NativeHolderSuccessHistorySource)
							require.True(t, installed, "the original finality source owns the new history capability")
							require.ErrorIs(t, full.VerifyFirstHolderRecord(nil, nil, nil, nil), drwa.ErrFinalityImport,
								"detached data or an interface cast alone is not accepted first-use history")
						}
					}
				}
				if cold {
					qualR22ColdRegistrationAckAnchor(t, pcf, owner.(*drwaMetaFinalityImport), service, chain, accounts, database, absent == "cold-full-history")
				}
				after, err := accounts.RootHash()
				require.NoError(t, err)
				require.Equal(t, before, after)
				require.Zero(t, accounts.JournalLen())
			})
		}
	}
}
