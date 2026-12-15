//go:build linux

package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/typeConverters"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	stateFactory "github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
)

type x20ProvenanceCore struct{ *qualD18Core }

func (c *x20ProvenanceCore) Uint64ByteSliceConverter() typeConverters.Uint64ByteSliceConverter {
	return converter.NewBigEndianConverter()
}

func x20ProvenanceAccounts(t *testing.T, auto bool) *state.AccountsDB {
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

// Model only the acquisition contract. Fixture headers, role and observer
// are deliberately synthetic; this does not prove original deployment,
// actual executable provenance, or recovery admission for any role.
func TestDRWAOriginalOutputNativeCapture(t *testing.T) {
	t.Helper()
	for _, self := range []uint32{0, core.MetachainShardId} {
		for _, auto := range []bool{false, true} {
			name := map[bool]string{true: "meta", false: "shard"}[self == core.MetachainShardId] + "/" + map[bool]string{true: "autoBalanced", false: "legacy"}[auto]
			t.Run(name, func(t *testing.T) {
				mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
				execution, proposal := x20ProvenanceAccounts(t, auto), x20ProvenanceAccounts(t, auto)
				root, err := execution.RootHash()
				require.NoError(t, err)
				proposalRoot, err := proposal.RootHash()
				require.NoError(t, err)
				chainID := []byte("provenance-fixture-chain")
				foreignRoot := hash.Compute("foreign-root fixture")
				genesis := map[uint32]data.HeaderHandler{
					0:                     &block.Header{ShardID: 0, ChainID: chainID, RootHash: foreignRoot},
					1:                     &block.Header{ShardID: 1, ChainID: chainID, RootHash: foreignRoot},
					core.MetachainShardId: &block.MetaBlock{ChainID: chainID, RootHash: foreignRoot},
				}
				require.NoError(t, genesis[self].SetRootHash(root))
				metaRaw, err := mar.Marshal(genesis[core.MetachainShardId])
				require.NoError(t, err)
				metaHash := hash.Compute(string(metaRaw))
				domain, err := common.ComputeDRWANetworkDomain(chainID, metaHash, hash)
				require.NoError(t, err)
				identityRaw, err := mar.Marshal(&batch.Batch{Data: [][]byte{[]byte("DRWA/DEPLOYMENT-IDENTITY/v1"), chainID,
					binary.BigEndian.AppendUint32(nil, 0), metaRaw, metaHash, domain}})
				require.NoError(t, err)
				digest := sha256.Sum256(identityRaw)
				identity, err := drwa.DecodeDeploymentIdentity(identityRaw, digest[:], chainID, 0,
					drwa.DeploymentIdentityBounds{Bytes: 4096, ChainIDBytes: 64, HeaderBytes: 2048}, mar, hash)
				require.NoError(t, err)

				var chain data.ChainHandler
				if self == core.MetachainShardId {
					chain, err = blockchain.NewMetaChain(statusHandler.NewNilStatusHandler())
				} else {
					chain, err = blockchain.NewBlockChain(statusHandler.NewNilStatusHandler())
				}
				require.NoError(t, err)
				native := dataRetriever.NewChainStorer()
				for _, unitID := range []dataRetriever.UnitType{dataRetriever.GetHeadersDataUnit(self), dataRetriever.GetHdrNonceHashDataUnit(self)} {
					storer, _ := qualEvidenceNativeStorer(t, t.TempDir(), unitID, 0)
					native.AddStorer(unitID, storer)
				}
				t.Cleanup(func() { require.NoError(t, native.CloseAll()) })
				coordinator, err := sharding.NewMultiShardCoordinator(2, self)
				require.NoError(t, err)
				path := filepath.Join(t.TempDir(), "native")
				pin := config.DRWAStartupReleaseBinary{Digest: sha256.Sum256([]byte("fixture image")), Bytes: 1}
				startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: path, ReleaseBinary: pin,
					RecordDigest: sha256.Sum256([]byte("fixture record")), SelectedConfiguration: &config.DRWAStartupConfiguration{
						RecordDigest: sha256.Sum256([]byte("fixture record")), MainConfigDigest: sha256.Sum256([]byte("fixture config")),
						RestartConfigDigest: sha256.Sum256([]byte("fixture restart")), ReleaseBinary: pin}}
				var epoch uint32
				pcf := &processComponentsFactory{
					coreData:                    &x20ProvenanceCore{&qualD18Core{path: path, chain: string(chainID)}},
					drwaDeploymentIdentity:      &config.DRWADeploymentIdentityConfig{DB: qualA77IdentityParameters()},
					drwaInitialProgrammeStartup: startup,
					bootstrapComponents: &mainFactoryMocks.BootstrapComponentsStub{ShCoordinator: coordinator,
						BootstrapParams: &bootstrapMocks.BootstrapParamsHandlerMock{EpochCalled: func() uint32 { return epoch }}},
					data: &factoryMock.DataComponentsMock{Blkc: chain, Storage: native},
					state: &factoryMock.StateComponentsHolderStub{
						AccountsAdapterCalled:         func() state.AccountsAdapter { return execution },
						AccountsAdapterProposalCalled: func() state.AccountsAdapter { return proposal },
					},
				}
				pcf.drwaOriginalGenesisStarted.Store(true)
				available := true
				pcf.drwaOriginalExecutedRelease = func(s *config.DRWAInitialProgrammeStartup) bool { return available && s.ReleaseBinary == pin }
				unit, err := pcf.openFinalizedDRWAGenesis(identity, genesis[core.MetachainShardId].(data.MetaHeaderHandler))
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, unit.Close()) })
				require.NoError(t, pcf.prepareGenesisBlock(genesis))
				require.NoError(t, execution.EnforceDRWANetworkPlaneHead())
				require.NoError(t, proposal.EnforceDRWANetworkPlaneHead())

				slot := converter.NewBigEndianConverter().ToByteSlice(0)
				selectedHash := bytes.Clone(chain.GetGenesisHeaderHash())
				before := func() {
					got, e := execution.RootHash()
					require.NoError(t, e)
					require.Equal(t, root, got)
					require.Zero(t, execution.JournalLen())
					got, e = proposal.RootHash()
					require.NoError(t, e)
					require.Equal(t, proposalRoot, got)
					require.Zero(t, proposal.JournalLen())
				}
				dir := syntheticOriginalOutputPath(t, path)
				refuse := func() {
					require.ErrorIs(t, pcf.recordOriginalGenerationProvenance(genesis), drwa.ErrDeploymentIdentity)
					requireNoSyntheticOutput(t, dir)
				}
				refused := func() {
					refuse()
					before()
				}
				startup.Persisted = true
				refused()
				startup.Persisted = false
				available = false
				refused()
				available = true
				epoch = 1
				refused()
				epoch = 0
				foreign := genesis[1]
				delete(genesis, 1)
				refused()
				genesis[1] = &block.Header{ShardID: 1, ChainID: chainID} // rootless never acquired
				refused()
				genesis[1] = foreign
				chain.SetGenesisHeaderHash(foreignRoot)
				refused()
				chain.SetGenesisHeaderHash(selectedHash)
				require.NoError(t, native.Put(dataRetriever.GetHdrNonceHashDataUnit(self), slot, foreignRoot))
				refused()
				require.NoError(t, native.Put(dataRetriever.GetHdrNonceHashDataUnit(self), slot, selectedHash))

				meta := genesis[core.MetachainShardId]
				differentMeta := meta.ShallowClone()
				require.NoError(t, differentMeta.SetRootHash(hash.Compute("different metachain commitment")))
				genesis[core.MetachainShardId] = differentMeta
				refused()
				genesis[core.MetachainShardId] = meta

				selected := chain.GetGenesisHeader()
				other := selected.ShallowClone()
				require.NoError(t, other.SetRootHash(hash.Compute("different chain header")))
				require.NoError(t, chain.SetGenesisHeader(other))
				refused()
				require.NoError(t, chain.SetGenesisHeader(selected))

				unitID := dataRetriever.GetHeadersDataUnit(self)
				selectedRaw, err := mar.Marshal(selected)
				require.NoError(t, err)
				require.NoError(t, native.Put(unitID, selectedHash, []byte("different stored bytes")))
				refused()
				require.NoError(t, native.Put(unitID, selectedHash, selectedRaw))

				account, err := execution.LoadAccount(core.SystemAccountAddress)
				require.NoError(t, err)
				require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("uncommitted fixture"), []byte("pending")))
				require.NoError(t, execution.SaveAccount(account))
				require.NotZero(t, execution.JournalLen())
				refuse()
				require.NoError(t, execution.RevertToSnapshot(0))
				before()

				executedRelease := pcf.drwaOriginalExecutedRelease
				calls := 0
				pcf.drwaOriginalExecutedRelease = func(selected *config.DRWAInitialProgrammeStartup) bool {
					calls++
					return calls == 1 && executedRelease(selected)
				}
				refused()
				require.Equal(t, 2, calls)
				pcf.drwaOriginalExecutedRelease = executedRelease

				attempt := &drwaOriginalGenerationAttempt{}
				lines := &bytes.Buffer{}
				previousLevel := log.GetLevel()
				log.SetLevel(logger.LogInfo)
				require.NoError(t, logger.AddLogObserver(lines, &logger.PlainFormatter{}))
				captureErr := attempt.capture(func() error {
					return pcf.recordOriginalGenerationProvenance(genesis)
				}, nil, func() error { t.Fatal("successful capture closed an owner"); return nil })
				require.NoError(t, logger.RemoveLogObserver(lines))
				log.SetLevel(previousLevel)
				require.NoError(t, captureErr)
				before()

				raw, err := os.ReadFile(dir)
				require.NoError(t, err)
				require.Equal(t, sha256.Sum256(raw), pcf.drwaGeneratedProvenancePin)
				var receipt struct {
					Schema                 string `json:"schema"`
					StartupRecordSHA256    string `json:"startup_record_sha256"`
					OriginalIdentitySHA256 string `json:"original_identity_sha256"`
					ProvenanceSHA256       string `json:"provenance_sha256"`
					OriginalRole           uint32 `json:"original_role"`
					ProvenanceBytes        int    `json:"provenance_bytes"`
				}
				const marker = "DRWA_ORIGINAL_GENERATION_CAPTURE_V1 "
				start := strings.Index(lines.String(), marker)
				require.GreaterOrEqual(t, start, 0, lines.String())
				payload := strings.SplitN(lines.String()[start+len(marker):], "\n", 2)[0]
				require.NoError(t, json.Unmarshal([]byte(payload), &receipt))
				var receiptFields map[string]json.RawMessage
				require.NoError(t, json.Unmarshal([]byte(payload), &receiptFields))
				require.Len(t, receiptFields, 6)
				require.NotContains(t, payload, "/", "native receipt must contain no absolute path")
				require.NotContains(t, payload, path)
				require.Equal(t, "drwa-original-capture-receipt-v1", receipt.Schema)
				require.Equal(t, fmt.Sprintf("%x", startup.RecordDigest), receipt.StartupRecordSHA256)
				require.Equal(t, fmt.Sprintf("%x", sha256.Sum256(identityRaw)), receipt.OriginalIdentitySHA256)
				require.Equal(t, self, receipt.OriginalRole)
				require.Equal(t, fmt.Sprintf("%x", sha256.Sum256(raw)), receipt.ProvenanceSHA256)
				require.Equal(t, len(raw), receipt.ProvenanceBytes)
				require.Equal(t, self, pcf.drwaGeneratedOriginalRole)
				require.True(t, pcf.drwaGeneratedCaptureBound)
				record := &batch.Batch{}
				require.NoError(t, mar.Unmarshal(record, raw))
				require.Len(t, record.Data, 10)
				require.Equal(t, identityRaw, record.Data[1])
				require.Equal(t, self, binary.BigEndian.Uint32(record.Data[4]))
				for i, id := range []uint32{0, 1, core.MetachainShardId} {
					header, e := mar.Marshal(genesis[id])
					require.NoError(t, e)
					require.Equal(t, header, record.Data[7+i])
				}
				observation, err := unit.readOriginalGenerationProvenance(drwaOriginalGenerationExpectation{
					recordSHA256: sha256.Sum256(raw), originalConfig: startup.SelectedConfiguration,
					originalDatabasePath: path, chainID: string(chainID), shardID: self, shardCount: 2,
					originalRole: self, originalRoleBound: true,
				}, mar, hash)
				require.NoError(t, err)
				require.Equal(t, root, observation.root)
				require.Equal(t, selectedHash, observation.hash)
				_, err = unit.db.Get([]byte(drwaOriginalGenerationProvenanceKey))
				require.ErrorIs(t, err, storage.ErrKeyNotFound)
			})
		}
	}
}
