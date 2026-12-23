package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	blockFactory "github.com/multiversx/mx-chain-go/factory/block"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/headerCheck"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type x10RevisionForkDetector struct {
	process.ForkDetector
}

func (f *x10RevisionForkDetector) GetHighestSettledBlockInfoWithRevision() (uint64, []byte, uint64) {
	nonce, hash := f.GetHighestSettledBlockInfo()
	return nonce, hash, 0
}

// The role transitions and bootstrap coordinates come from the team logs.
// The rooted accounts, headers, result and fork selection are synthetic.
func TestX10PersistedRegistryRestart(t *testing.T) {
	for _, tc := range []struct {
		node            string
		from, to, epoch uint32
		bootstrapRound  uint64
	}{
		{"validator1-meta-to-shard0", core.MetachainShardId, 0, 1, 98},
		{"validator9-shard1-to-shard0", 1, 0, 2, 200},
		{"validator19-shard0-to-shard1", 0, 1, 2, 200},
		{"validator12-shard2-to-shard1", 2, 1, 3, 1200},
		{"validator7-shard0-to-meta", 0, core.MetachainShardId, 1, 128},
	} {
		modes := []string{"valid", "missing-pin", "wrong-pin", "wrong-pin-fail-closed", "missing-history", "invalid-history", "late-head", "changed-head"}
		if tc.to == core.MetachainShardId {
			modes = []string{"metachain-control"}
		}
		for _, mode := range modes {
			t.Run(tc.node+"/"+mode, func(t *testing.T) {
				accounts := nativeHistoryTestAccounts(t, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
				t.Cleanup(func() { require.NoError(t, accounts.Close()) })
				records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
				qualSP225PopulateGenesisStore(t, accounts, records, retainedBytes, newRecordsPerEpoch)
				pcf, _, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, tc.to, accounts)
				require.NotEqual(t, tc.from, tc.to)
				owner := pcf.data.(*factoryMock.DataComponentsMock)
				chain := owner.Blockchain()
				service := owner.Storage.(*dataRetriever.ChainStorer)
				startup := pcf.drwaInitialProgrammeStartup
				pcf.coreData.(*factoryMock.CoreComponentsMock).PathHdl = &testscommon.PathManagerStub{
					DatabasePathCalled: func() string { return startup.OriginalDatabasePath },
				}
				mar, hash, nonce := pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), pcf.coreData.Uint64ByteSliceConverter()
				pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = qualWindowTimeFlags()
				headerUnit := dataRetriever.GetHeadersDataUnit(tc.to)
				nonceUnit := dataRetriever.GetHdrNonceHashDataUnit(tc.to)
				for _, unit := range []dataRetriever.UnitType{headerUnit, nonceUnit} {
					storer, _ := qualEvidenceNativeStorer(t, t.TempDir(), unit, tc.epoch)
					service.AddStorer(unit, storer)
				}
				writer, _ := x10EvidenceWriterStorer(t, t.TempDir(), tc.epoch, nil)
				service.AddStorer(dataRetriever.ExecutionResultsUnit, writer)
				service.SetEpochForPutOperation(tc.epoch)
				originalRetentionService := dataRetriever.NewChainStorer()
				_, err := OpenDRWAFinalityEvidenceRetention(originalRetentionService, startup.OriginalDatabasePath,
					pcf.drwaDeploymentIdentity.DB, hash.Size(), startup.Limits, true)
				require.NoError(t, err)
				require.NoError(t, originalRetentionService.CloseAll())
				root, err := accounts.RootHash()
				require.NoError(t, err)
				genesis := chain.GetGenesisHeader()
				genesisRaw, err := mar.Marshal(genesis)
				require.NoError(t, err)
				genesisHash := hash.Compute(string(genesisRaw))
				require.Equal(t, root, genesis.GetRootHash())
				require.NoError(t, pcf.prepareGenesisBlock(map[uint32]data.HeaderHandler{tc.to: genesis}))

				// Lane I item 3 (Round 57): the persisted metachain anchors its
				// history on the same sealed record, so every role seeds it.
				x10SeedSyntheticProvenance(t, pcf, genesis, tc.from, tc.epoch, mode)
				if mode == "wrong-pin-fail-closed" {
					pcf.drwaPersistedProvenancePin = sha256.Sum256([]byte("wrong sealed provenance"))
					pcf.drwaInitialProgrammeCompanion.PersistedProvenancePin = pcf.drwaPersistedProvenancePin
				}
				startup.Persisted = true
				blocks := fresh21StorageTestLaterEpochHeaders(t, pcf, accounts)
				pcf.bootstrapComponents.(*mainFactoryMocks.BootstrapComponentsStub).BootstrapParams =
					&bootstrapMocks.BootstrapParamsHandlerMock{EpochCalled: func() uint32 { return tc.epoch }}
				blocks = x10NativeRestartGenesis(t, pcf)
				versions, err := blockFactory.NewHeaderVersionHandler([]config.VersionByEpochs{{StartEpoch: 0, Version: "*"}}, "x10")
				require.NoError(t, err)
				integrity, err := headerCheck.NewHeaderIntegrityVerifier([]byte(pcf.coreData.ChainID()), versions)
				require.NoError(t, err)
				pcf.bootstrapComponents.(*mainFactoryMocks.BootstrapComponentsStub).HdrIntegrityVerifier = integrity
				validator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{
					Hasher: hash, Marshalizer: mar, EnableEpochsHandler: pcf.coreData.EnableEpochsHandler(),
				})
				require.NoError(t, err)
				require.NoError(t, pcf.setGenesisHeader(blocks))
				require.NoError(t, pcf.prepareGenesisBlock(blocks))
				require.Empty(t, chain.GetGenesisHeader().GetRootHash())

				var forks []process.ForkDetector
				var settled data.HeaderHandler
				var selected, previous []byte
				var selectionReads int
				changedSelection := false
				if tc.to != core.MetachainShardId {
					parentHash, parentResult := x10StoreHistoryHeader(t, service, tc.to, tc.epoch, 1, tc.bootstrapRound-1, genesisHash, root, nil, pcf)
					previous = parentHash
					settledHash, settledResult := x10StoreHistoryHeader(t, service, tc.to, tc.epoch, 2, tc.bootstrapRound, parentHash, root, parentResult.BaseExecutionResult, pcf)
					settledRaw, readErr := service.Get(headerUnit, settledHash)
					require.NoError(t, readErr)
					var decodeErr error
					settled, decodeErr = process.UnmarshalHeader(tc.to, mar, settledRaw)
					require.NoError(t, decodeErr)
					chain.(interface {
						SetLastExecutionInfo(data.HeaderHandler, data.BaseExecutionResultHandler)
					}).SetLastExecutionInfo(settled, settledResult)
					if mode == "missing-history" {
						store, e := service.GetStorer(dataRetriever.ExecutionResultsUnit)
						require.NoError(t, e)
						require.NoError(t, store.RemoveFromCurrentEpoch(parentHash))
					}
					if mode == "invalid-history" {
						require.NoError(t, service.Put(nonceUnit, nonce.ToByteSlice(1), settledHash))
					}
					if mode != "late-head" {
						selected = settledHash
					}
					forks = []process.ForkDetector{&processMocks.ForkDetectorStub{GetHighestSettledBlockInfoCalled: func() (uint64, []byte) {
						selectionReads++
						if changedSelection && selectionReads%3 == 0 {
							return settled.GetNonce(), parentHash
						}
						return settled.GetNonce(), selected
					}}}
				}

				if mode == "valid" {
					forks[0] = &x10RevisionForkDetector{ForkDetector: forks[0]}
				}
				handler, err := pcf.newDRWAFinalityImport(accounts, validator, forks...)
				if mode == "wrong-pin-fail-closed" || mode == "wrong-pin" || mode == "missing-pin" {
					require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
					require.Nil(t, handler)
					return
				}
				require.NoError(t, err)
				if tc.to == core.MetachainShardId {
					require.IsType(t, &drwaMetaFinalityImport{}, handler)
					// Lane I item 3 (Round 57): the persisted metachain history
					// owner is anchored on the sealed record's metachain
					// genesis (the deployment identity's), never on the
					// rootless placeholder the chain now holds.
					source := handler.(*drwaMetaFinalityImport).FinalityImport.EvidenceRetention().(*drwaFinalityEvidence)
					require.NotNil(t, source.history)
					require.True(t, source.history.persisted)
					require.Equal(t, genesisRaw, source.history.genesis)
					require.Equal(t, genesisHash, source.history.genesisHash)
					require.Equal(t, pcf.drwaInitialHistoryIdentity().Header(), source.history.genesis)
					require.NoError(t, source.RegistrySettlementReady(), "the shard registry gate is not the metachain's")
				} else {
					importer := handler.(*drwa.FinalityImport)
					registry := pcf.drwaShardRegistrySource.(*drwa.ShardRegistry)
					require.NoError(t, importer.BindRegistrySettlement(registry, startup.Minimum.MaxEverTokens))
					source := importer.EvidenceRetention().(*drwaFinalityEvidence)
					require.Nil(t, source.registryOrigins, "the detached reader is gated by recovery readiness")
					if mode == "missing-pin" {
						raw, e := service.Get(headerUnit, previous)
						require.NoError(t, e)
						header, e := process.UnmarshalHeader(tc.to, mar, raw)
						require.NoError(t, e)
						require.NoError(t, source.PinNativeWindowRecord(headerUnit, header, previous, raw, nil, nil))
					}
					snapshot, err := source.retention.store.Get([]byte(finalityRetentionKey))
					require.NoError(t, err)
					require.NoError(t, registry.BeginExecution())
					member, classificationErr := registry.ClassifyToken([]byte("ORDINARY-abcdef"))
					require.NoError(t, classificationErr)
					require.False(t, member)
					switch mode {
					case "valid":
						require.NotNil(t, source.persistedRegistrySelect)
						require.NoError(t, source.RegistrySettlementReady())
						through, members, readErr := source.registryWindowSnapshot(settled, selected)
						require.NoError(t, readErr)
						require.EqualValues(t, 1, through)
						require.Empty(t, members)
						if tc.to == 0 && tc.epoch == 1 {
							x10CheckPersistedHistoryRefusals(t, pcf, source, settled, selected)
						}
					case "missing-pin":
						require.Nil(t, source.history, "disk data never supplies its own provenance pin")
						refusal := source.RegistrySettlementReady()
						require.ErrorIs(t, refusal, drwa.ErrFinalityImport)
						require.ErrorIs(t, refusal, vm.ErrDRWAExecution)
						require.NoError(t, source.AdvanceNativeWindow(settled, selected), "pending registry history does not stop native catch-up")
						_, err = source.retention.read(headerUnit, tc.epoch, previous)
						require.NoError(t, err, "pending registry history must keep the older pin")
						source.retention.failure = storage.ErrKeyNotFound
						require.ErrorIs(t, source.AdvanceNativeWindow(settled, selected), vm.ErrDRWAExecution)
						source.retention.failure = nil
					case "late-head":
						require.ErrorIs(t, source.RegistrySettlementReady(), drwa.ErrFinalityImport)
						selected, err = core.CalculateHash(mar, hash, settled)
						require.NoError(t, err)
						require.NoError(t, source.RegistrySettlementReady())
					case "changed-head":
						changedSelection = true
						require.ErrorIs(t, source.RegistrySettlementReady(), drwa.ErrFinalityImport)
					default:
						require.ErrorIs(t, source.RegistrySettlementReady(), drwa.ErrFinalityImport)
					}
					after, err := source.retention.store.Get([]byte(finalityRetentionKey))
					require.NoError(t, err)
					require.Equal(t, snapshot, after, "readiness must never mutate the retention journal")
				}
				got, err := service.Get(headerUnit, genesisHash)
				require.NoError(t, err)
				require.Equal(t, genesisRaw, got)
				index, err := service.Get(nonceUnit, nonce.ToByteSlice(genesis.GetNonce()))
				require.NoError(t, err)
				require.Equal(t, genesisHash, index)
				after, err := accounts.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Zero(t, accounts.JournalLen())
			})
		}
	}
}

func x10NativeRestartGenesis(t *testing.T, pcf *processComponentsFactory) map[uint32]data.HeaderHandler {
	t.Helper()
	blocks, _, err := pcf.generateGenesisHeadersAndApplyInitialBalances()
	require.NoError(t, err)
	return blocks
}

func x10StoreHistoryHeader(t *testing.T, store *dataRetriever.ChainStorer, shard, epoch uint32, nonce, round uint64,
	prev, root []byte, prior *block.BaseExecutionResult, pcf *processComponentsFactory) ([]byte, *block.ExecutionResult) {
	t.Helper()
	mar, hash := pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher()
	header := &block.HeaderV3{ShardID: shard, Epoch: epoch, Nonce: nonce, Round: round, TimestampMs: round * 1000, ChainID: []byte(pcf.coreData.ChainID()),
		PrevHash: prev, SoftwareVersion: []byte("x10"), LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: prior}}
	if prior != nil {
		require.NoError(t, header.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{&block.ExecutionResult{BaseExecutionResult: prior}}))
	}
	raw, err := mar.Marshal(header)
	require.NoError(t, err)
	digest := hash.Compute(string(raw))
	require.NoError(t, store.Put(dataRetriever.GetHeadersDataUnit(shard), digest, raw))
	require.NoError(t, store.Put(dataRetriever.GetHdrNonceHashDataUnit(shard), pcf.coreData.Uint64ByteSliceConverter().ToByteSlice(nonce), digest))
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: digest, HeaderNonce: nonce, HeaderRound: round, HeaderEpoch: epoch, RootHash: root,
	}}
	raw, err = mar.Marshal(result)
	require.NoError(t, err)
	results, err := store.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	require.NoError(t, results.PutInEpoch(digest, raw, epoch))
	return digest, result
}

// The pin is calculated in the fixture before the protected store opens. It
// is a synthetic supplied pin, never a pin discovered from production storage.
func x10SeedSyntheticProvenance(t *testing.T, pcf *processComponentsFactory, genesis data.HeaderHandler, originalRole, epoch uint32, mode string) {
	t.Helper()
	x10SeedSyntheticIdentity(t, pcf, genesis, originalRole, epoch, mode, false)
}

// x10SeedSyntheticIdentity is x10SeedSyntheticProvenance; with fresh it
// instead opens the same synthetic identity as an original node still
// running since genesis holds it (fresh mode, the original configuration
// selected, no predecessor and no restart provenance read).
func x10SeedSyntheticIdentity(t *testing.T, pcf *processComponentsFactory, genesis data.HeaderHandler, originalRole, epoch uint32, mode string, fresh bool) {
	t.Helper()
	x10SeedSyntheticIdentityRoot(t, pcf, genesis, originalRole, epoch, mode, fresh, nil)
}

// x10SeedSyntheticIdentityRoot is x10SeedSyntheticIdentity; a non-nil
// metaRoot is the synthetic metachain genesis root of an execution shard's
// identity (a root committed in its native user trie).
func x10SeedSyntheticIdentityRoot(t *testing.T, pcf *processComponentsFactory, genesis data.HeaderHandler, originalRole, epoch uint32, mode string, fresh bool, metaRoot []byte) {
	t.Helper()
	startup := pcf.drwaInitialProgrammeStartup
	mar, hash := pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher()
	chainID := []byte(pcf.coreData.ChainID())
	if metaRoot == nil {
		metaRoot = hash.Compute("synthetic X10 metachain root")
	}
	var meta data.HeaderHandler = &block.MetaBlock{ChainID: chainID, RootHash: metaRoot}
	if genesis.GetShardID() == core.MetachainShardId {
		// A metachain role's own genesis is the record's metachain header,
		// which the decoder binds to the deployment identity.
		meta = genesis
	}
	metaRaw, err := mar.Marshal(meta)
	require.NoError(t, err)
	metaHash := hash.Compute(string(metaRaw))
	domain, err := common.ComputeDRWANetworkDomain(chainID, metaHash, hash)
	require.NoError(t, err)
	identityRaw, err := mar.Marshal(&batch.Batch{Data: [][]byte{
		[]byte("DRWA/DEPLOYMENT-IDENTITY/v1"), chainID, binary.BigEndian.AppendUint32(nil, 0), metaRaw, metaHash, domain,
	}})
	require.NoError(t, err)
	pin := sha256.Sum256(identityRaw)
	identity, err := drwa.DecodeDeploymentIdentity(identityRaw, pin[:], chainID, 0,
		drwa.DeploymentIdentityBounds{Bytes: 4096, ChainIDBytes: 64, HeaderBytes: 2048}, mar, hash)
	require.NoError(t, err)
	original := &config.DRWAStartupConfiguration{
		RecordDigest:        sha256.Sum256([]byte("synthetic X10 original startup")),
		MainConfigDigest:    sha256.Sum256([]byte("synthetic X10 main configuration")),
		RestartConfigDigest: sha256.Sum256([]byte("synthetic X10 restart configuration")),
		ReleaseBinary:       config.DRWAStartupReleaseBinary{Bytes: 23, Digest: sha256.Sum256([]byte("synthetic release image"))},
	}
	selected := *original
	selected.RecordDigest = sha256.Sum256([]byte("synthetic X10 restart startup"))
	startup.SelectedConfiguration, startup.PredecessorConfiguration = &selected, original
	startup.RecordDigest, startup.ReleaseBinary = selected.RecordDigest, original.ReleaseBinary
	path := startup.OriginalDatabasePath
	commitment := startupCommitment(original, identityRaw, path)
	if fresh {
		startup.SelectedConfiguration, startup.PredecessorConfiguration = original, nil
		startup.RecordDigest = original.RecordDigest
		unit, openErr := pcf.drwaIdentityOwner.open(path, pcf.drwaDeploymentIdentity.DB, identity,
			drwaIdentityMode{freshGenesis: true, finalizedMetachainHeader: identity.Header(), startupCommitment: commitment})
		require.NoError(t, openErr)
		t.Cleanup(func() { require.NoError(t, unit.Close()) })
		return
	}
	shards := pcf.bootstrapComponents.ShardCoordinator().NumberOfShards()
	fields := [][]byte{[]byte(drwaOriginalGenerationProvenanceKey), identityRaw, commitment,
		binary.BigEndian.AppendUint32(nil, shards), binary.BigEndian.AppendUint32(nil, originalRole),
		original.ReleaseBinary.Digest[:], binary.BigEndian.AppendUint64(nil, uint64(original.ReleaseBinary.Bytes))}
	for shard := uint32(0); shard < shards; shard++ {
		var header data.HeaderHandler = &block.Header{ShardID: shard, ChainID: chainID, RootHash: hash.Compute("synthetic X10 other shard root")}
		if shard == genesis.GetShardID() {
			header = genesis
		}
		raw, encodeErr := mar.Marshal(header)
		require.NoError(t, encodeErr)
		fields = append(fields, raw)
	}
	record, err := mar.Marshal(&batch.Batch{Data: append(fields, metaRaw)})
	require.NoError(t, err)
	switch mode {
	case "missing-pin":
	case "wrong-pin":
		pcf.drwaPersistedProvenancePin = sha256.Sum256([]byte("synthetic different role pin"))
	default:
		pcf.drwaPersistedProvenancePin = sha256.Sum256(record)
	}
	pcf.drwaInitialProgrammeCompanion.PersistedProvenancePin = pcf.drwaPersistedProvenancePin
	pcf.drwaOriginalExecutingRole = originalRole
	pcf.drwaOriginalRoleBound = true
	pcf.drwaInitialProgrammeCompanion.OriginalExecutingRole = originalRole
	pcf.drwaInitialProgrammeCompanion.OriginalRoleBound = true
	parameters := pcf.drwaDeploymentIdentity.DB
	originalOwner := &drwaIdentityLifecycle{}
	initial := drwaIdentityMode{freshGenesis: true, finalizedMetachainHeader: identity.Header()}
	initial.startupCommitment = commitment
	unit, err := originalOwner.open(path, parameters, identity, initial)
	require.NoError(t, err)
	identityPath, err := drwaIdentityPath(path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(identityPath, drwaOriginalGenerationProvenanceKey), record, 0400))
	require.NoError(t, unit.Close())
	unit, err = pcf.drwaIdentityOwner.open(path, parameters, identity, drwaIdentityMode{startEpoch: epoch, startupCommitment: commitment})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unit.Close()) })
}

func x10CheckPersistedHistoryRefusals(t *testing.T, pcf *processComponentsFactory, source *drwaFinalityEvidence, settled data.HeaderHandler, selected []byte) {
	t.Helper()
	history := source.history
	identity := history.deployment()
	genesis := &block.MetaBlock{}
	require.NoError(t, source.marshaller.Unmarshal(genesis, identity.Header()))
	binding := drwa.NativeInitialPlaneBinding{Domain: identity.Domain(), GenesisHash: identity.GenesisHash(), GenesisRoot: genesis.GetRootHash()}
	require.NoError(t, source.acceptedNativeGenesisPreservingErrors(history, binding))

	t.Run("rooted-bootstrap-scaffold", func(t *testing.T) {
		chain := pcf.data.Blockchain()
		scaffold := chain.GetGenesisHeader()
		t.Cleanup(func() { require.NoError(t, chain.SetGenesisHeader(scaffold)) })
		require.NoError(t, chain.SetGenesisHeader(&block.Header{ShardID: scaffold.GetShardID(), Epoch: scaffold.GetEpoch(),
			Nonce: scaffold.GetNonce(), Round: scaffold.GetRound(), RootHash: []byte("not a bootstrap scaffold")}))
		found, err := pcf.newPersistedNativeAcceptedHistory(source, history.validator)
		// Lane I item 3: a placeholder that does not match this node's sealed
		// identity is its own configuration. Construction aborts startup
		// (node-local, never a nil history that refuses each later use).
		require.Nil(t, found)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.ErrorContains(t, err, "persisted genesis placeholder")
	})
	t.Run("identity-store-fault", func(t *testing.T) {
		// Lane I item 3 (Y02 High 1): a failed read of this node's identity
		// unit aborts construction with its node-local cause; a nil history
		// is never installed in its place.
		unit := pcf.drwaIdentityOwner.currentUnit()
		db := unit.db
		swap := func(to drwaIdentityDB) {
			pcf.drwaIdentityOwner.mutex.Lock()
			unit.db = to
			pcf.drwaIdentityOwner.mutex.Unlock()
		}
		t.Cleanup(func() { swap(db) })
		cause := errors.New("SYNTHETIC: identity unit read")
		swap(&laneI3IdentityReadFault{drwaIdentityDB: db, failure: cause})
		found, err := pcf.newPersistedNativeAcceptedHistory(source, history.validator)
		require.Nil(t, found)
		require.ErrorIs(t, err, cause)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		// At use, the installed history reports the same read's class.
		laneI3RequireNodeLocal(t, history.deploymentFault(), cause, "at use")
		swap(db)
		found, err = pcf.newPersistedNativeAcceptedHistory(source, history.validator)
		require.NoError(t, err)
		require.NotNil(t, found, "the restored unit reads again")
	})
	t.Run("persisted-construction-wiring", func(t *testing.T) {
		// Lane I item 3: no owner to read the identity from, or no header
		// validator: this node's wiring aborts startup (node-local), never a
		// nil history.
		found, err := pcf.newPersistedNativeAcceptedHistory(source, nil)
		require.Nil(t, found)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.ErrorContains(t, err, "persisted native accepted history: chain, validator, integrity or nonce owner")
		unit := pcf.drwaIdentityOwner.currentUnit()
		pcf.drwaIdentityOwner.mutex.Lock()
		pcf.drwaIdentityOwner.unit = nil
		pcf.drwaIdentityOwner.mutex.Unlock()
		found, err = pcf.newPersistedNativeAcceptedHistory(source, history.validator)
		pcf.drwaIdentityOwner.mutex.Lock()
		pcf.drwaIdentityOwner.unit = unit
		pcf.drwaIdentityOwner.mutex.Unlock()
		require.Nil(t, found)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.ErrorContains(t, err, "persisted native accepted history: deployment identity owner")
		found, err = pcf.newPersistedNativeAcceptedHistory(source, history.validator)
		require.NoError(t, err)
		require.NotNil(t, found)
	})
	t.Run("missing-live-identity-at-bind", func(t *testing.T) {
		config := pcf.drwaInitialProgrammeStartup
		t.Cleanup(func() { pcf.drwaInitialProgrammeStartup = config })
		pcf.drwaInitialProgrammeStartup = nil
		found, err := pcf.newPersistedNativeAcceptedHistory(source, history.validator)
		require.ErrorIs(t, err, errDRWAProvenanceMissing)
		require.Nil(t, found)
	})

	result := settled.GetExecutionResultsHandlers()[0].(*block.ExecutionResult)
	writers, err := source.persistedRegistryWriterView()
	require.NoError(t, err)
	verify := func(header data.HeaderHandler, hash []byte, summary data.BaseExecutionResultHandler) error {
		_, err := source.verifyPersistedRegistryHistory(header, hash, summary, nil, writers.writer)
		return err
	}
	t.Run("wrong-result-root", func(t *testing.T) {
		mismatched := *result.BaseExecutionResult
		mismatched.RootHash = bytes.Repeat([]byte{0xce}, len(result.GetRootHash()))
		require.ErrorIs(t, verify(settled, selected, &block.ExecutionResult{BaseExecutionResult: &mismatched}), drwa.ErrFinalityImport)
	})
	t.Run("wrong-head-coordinate", func(t *testing.T) {
		head := &block.HeaderV3{Nonce: settled.GetNonce() + 1}
		require.ErrorIs(t, verify(head, selected, result), drwa.ErrFinalityImport)
	})
	t.Run("wrong-parent-construction", func(t *testing.T) {
		validator := history.validator
		defer func() { history.validator = validator }()
		cause := errors.New("synthetic invalid header ancestry")
		history.validator = &factoryMock.HeaderValidatorStub{IsHeaderConstructionValidCalled: func(data.HeaderHandler, data.HeaderHandler) error {
			return cause
		}}
		err := verify(settled, selected, result)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.ErrorIs(t, err, cause)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
	t.Run("parent-integrity-cause", func(t *testing.T) {
		original := history.integrity
		defer func() { history.integrity = original }()
		cause := errors.New("synthetic committed parent integrity")
		history.integrity = &processMock.HeaderIntegrityVerifierStub{VerifyCalled: func(data.HeaderHandler) error { return cause }}
		err := verify(settled, selected, result)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.ErrorIs(t, err, cause)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
	t.Run("genesis-marshal-cause", func(t *testing.T) {
		original := source.marshaller
		defer func() { source.marshaller = original }()
		cause := errors.New("synthetic genesis marshal")
		genesisCalls := 0
		source.marshaller = &marshallerMock.MarshalizerStub{
			MarshalCalled: func(obj interface{}) ([]byte, error) {
				if header, ok := obj.(data.HeaderHandler); ok && header.GetNonce() == history.genesisNonce {
					genesisCalls++
					if genesisCalls == 2 {
						return nil, cause
					}
				}
				return original.Marshal(obj)
			},
			UnmarshalCalled: original.Unmarshal,
		}
		err := verify(settled, selected, result)
		require.Equal(t, 2, genesisCalls)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.ErrorIs(t, err, cause)
	})
	for _, at := range []struct {
		name  string
		index int
	}{
		{"pending-result-marshal-cause", 1},
		{"selected-result-marshal-cause", 2},
	} {
		t.Run(at.name, func(t *testing.T) {
			original := source.marshaller
			defer func() { source.marshaller = original }()
			cause := errors.New("synthetic selected result marshal")
			resultCalls := 0
			source.marshaller = &marshallerMock.MarshalizerStub{
				MarshalCalled: func(obj interface{}) ([]byte, error) {
					if _, ok := obj.(*block.ExecutionResult); ok {
						resultCalls++
						if resultCalls == at.index {
							return nil, cause
						}
					}
					return original.Marshal(obj)
				},
				UnmarshalCalled: original.Unmarshal,
			}
			err := verify(settled, selected, result)
			require.GreaterOrEqual(t, resultCalls, at.index)
			require.ErrorIs(t, err, drwa.ErrFinalityImport)
			require.ErrorIs(t, err, cause)
		})
	}
	t.Run("writer-batch-cause", func(t *testing.T) {
		cause := vm.DRWALocalRecordFault("synthetic persisted writer", storage.ErrKeyNotFound)
		_, err := source.verifyPersistedRegistryHistory(settled, selected, result, nil,
			&x10FailurePersistedWriter{persistedRegistryWriter: writers.writer, failure: cause})
		require.ErrorIs(t, err, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
	t.Run("writer-batch-flush-cause", func(t *testing.T) {
		// Two real selected results in successive epochs make writers.add
		// flush the older batch before it adds the next record.
		service, ok := source.storage.(*dataRetriever.ChainStorer)
		require.True(t, ok)
		shard, epoch := history.shard, settled.GetEpoch()
		headerUnit := dataRetriever.GetHeadersDataUnit(shard)
		nonceUnit := dataRetriever.GetHdrNonceHashDataUnit(shard)
		converter := pcf.coreData.Uint64ByteSliceConverter()
		oldOne, err := service.Get(nonceUnit, converter.ToByteSlice(1))
		require.NoError(t, err)
		oldTwo, err := service.Get(nonceUnit, converter.ToByteSlice(2))
		require.NoError(t, err)
		defer func() {
			require.NoError(t, service.Put(nonceUnit, converter.ToByteSlice(1), oldOne))
			require.NoError(t, service.Put(nonceUnit, converter.ToByteSlice(2), oldTwo))
		}()
		root := result.GetRootHash()
		oneHash, oneResult := x10StoreHistoryHeader(t, service, shard, epoch-1, 1,
			settled.GetRound()+10, history.genesisHash, root, nil, pcf)
		twoHash, twoResult := x10StoreHistoryHeader(t, service, shard, epoch, 2,
			settled.GetRound()+11, oneHash, root, oneResult.BaseExecutionResult, pcf)
		threeHash, _ := x10StoreHistoryHeader(t, service, shard, epoch, 3,
			settled.GetRound()+12, twoHash, root, twoResult.BaseExecutionResult, pcf)
		raw, err := service.Get(headerUnit, threeHash)
		require.NoError(t, err)
		head, err := process.UnmarshalHeader(shard, source.marshaller, raw)
		require.NoError(t, err)
		cause := vm.DRWALocalRecordFault("synthetic writer epoch flush", storage.ErrKeyNotFound)
		calls := 0
		writer := &x10FailurePersistedWriter{persistedRegistryWriter: writers.writer,
			verifyCalled: func(observedEpoch uint32, expected map[string][]byte) error {
				calls++
				require.Equal(t, epoch, observedEpoch)
				require.Contains(t, expected, string(twoHash))
				require.NotContains(t, expected, string(oneHash))
				return cause
			}}
		_, err = source.verifyPersistedRegistryHistory(head, threeHash, twoResult, nil, writer)
		require.Equal(t, 1, calls, "the failure must occur while writers.add flushes")
		require.ErrorIs(t, err, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
	t.Run("no-settled-result-in-prefix", func(t *testing.T) {
		mismatched := *result.BaseExecutionResult
		mismatched.HeaderNonce = 0
		require.ErrorIs(t, verify(settled, selected, &block.ExecutionResult{BaseExecutionResult: &mismatched}), drwa.ErrFinalityImport)
	})
	t.Run("wrong-generation-anchor", func(t *testing.T) {
		original := history.genesis
		defer func() { history.genesis = original }()
		history.genesis = []byte("synthetic unrelated role anchor")
		require.ErrorIs(t, verify(settled, selected, result), drwa.ErrFinalityImport)
		require.ErrorIs(t, source.acceptedNativeGenesisPreservingErrors(history, binding), vm.ErrDRWAExecution)
	})
	t.Run("wrong-chain", func(t *testing.T) {
		original := history.chainID
		defer func() { history.chainID = original }()
		history.chainID = []byte("synthetic unrelated chain")
		require.ErrorIs(t, verify(settled, selected, result), drwa.ErrFinalityImport)
	})
	t.Run("identity-lost-at-genesis-step", func(t *testing.T) {
		// Lane I item 3 (round 2 M18): the identity passed the entry check of
		// this invocation and is gone at the genesis step: the repeat is this
		// node's own identity unit (node-local), never the history refusal.
		original := history.deployment
		defer func() { history.deployment = original }()
		calls := 0
		history.deployment = func() *drwa.DeploymentIdentity { calls++; return original() }
		require.NoError(t, verify(settled, selected, result))
		require.GreaterOrEqual(t, calls, 2, "the entry check and the genesis step")
		last, seen := calls, 0
		history.deployment = func() *drwa.DeploymentIdentity {
			seen++
			if seen >= last {
				return nil
			}
			return original()
		}
		err := verify(settled, selected, result)
		require.Equal(t, last, seen, "only the genesis step saw no identity")
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
	t.Run("closed-identity", func(t *testing.T) {
		original := history.deployment
		defer func() { history.deployment = original }()
		history.deployment = func() *drwa.DeploymentIdentity { return nil }
		err := verify(settled, selected, result)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		// Lane I item 3: this node's own identity unit (node-local).
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
}

type laneI3IdentityReadFault struct {
	drwaIdentityDB
	failure error
}

type x10FailurePersistedWriter struct {
	persistedRegistryWriter
	failure      error
	verifyCalled func(uint32, map[string][]byte) error
}

func (w *x10FailurePersistedWriter) VerifyPersistedWriterBatch(epoch uint32, expected map[string][]byte) error {
	if w.verifyCalled != nil {
		return w.verifyCalled(epoch, expected)
	}
	return w.failure
}

func (f *laneI3IdentityReadFault) Get([]byte) ([]byte, error) { return nil, f.failure }
