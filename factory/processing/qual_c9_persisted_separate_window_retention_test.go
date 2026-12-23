package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	blockFactory "github.com/multiversx/mx-chain-go/factory/block"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/headerCheck"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// C9 (audit c7 F3/O1): a later-epoch restart of a shard node is a persisted
// start (processComponents.go NewProcessComponentsFactory). It binds only the
// persisted registry-origin reader (drwaRegistryOriginRetention.go
// BindRegistryOriginRetention). On the separate native window the registry
// reconcile must still run, so a registry-confirmed expired origin is
// archived under its registry consumer exactly as on a native start
// (TestQualR22EXT3SeparateRegistryWindowRetention), and an origin whose
// registry disposition is unknown is withheld from release as the legacy
// journal does (drwaNativeWindowRetention.go advanceNativeWindow).
//
// Real components: the classified process-components factory constructs
// the persisted shard owner over real LevelDB retention, the real separate
// native window store reopened from a native start, real native header and
// execution-result storers, the real ShardRegistry binding and the real
// persisted registry snapshot. The role transition is the X10 team-log
// coordinate validator9 shard 1 -> shard 0 at epoch 2. Registry membership
// of the retained origin is a labelled synthetic addition to the real
// reader's result: the empty genesis registry holds no member, and the
// registry decoder is exercised by TestQualSP222RegistryPendingSettlementAndPaidRedrive.
func TestQualC9PersistedSeparateWindowKeepsRegistryOrigins(t *testing.T) {
	for _, mode := range []string{"confirmed", "unconfirmed", "registry-history-unknown"} {
		t.Run(mode, func(t *testing.T) {
			qualC9PersistedSeparateWindow(t, mode)
		})
	}
}

func qualC9PersistedSeparateWindow(t *testing.T, mode string) {
	const from, to, epoch, bootstrapRound = uint32(1), uint32(0), uint32(2), uint64(200)
	originEpoch := epoch
	accounts := nativeHistoryTestAccounts(t, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	qualSP225PopulateGenesisStore(t, accounts, records, retainedBytes, newRecordsPerEpoch)
	pcf, _, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, to, accounts)
	owner := pcf.data.(*factoryMock.DataComponentsMock)
	chain := owner.Blockchain()
	service := owner.Storage.(*dataRetriever.ChainStorer)
	startup := pcf.drwaInitialProgrammeStartup
	// The production separate-history layout: the 8 KiB journal frame plus
	// the shipped X65 R2 native-history selection.
	startup.Limits.AggregateBytes = 8192
	selection := config.DRWANativeHistoryLimits{Bytes: 8388608, Entries: 64}
	pcf.drwaInitialProgrammeCompanion.NativeHistory = selection
	pcf.coreData.(*factoryMock.CoreComponentsMock).PathHdl = &testscommon.PathManagerStub{
		DatabasePathCalled: func() string { return startup.OriginalDatabasePath },
	}
	mar, hash := pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher()
	pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = qualWindowTimeFlags()
	headerUnit := dataRetriever.GetHeadersDataUnit(to)
	nonceUnit := dataRetriever.GetHdrNonceHashDataUnit(to)
	for _, unit := range []dataRetriever.UnitType{headerUnit, nonceUnit} {
		storer, _ := qualEvidenceNativeStorer(t, t.TempDir(), unit, epoch)
		service.AddStorer(unit, storer)
	}
	writer, _ := x10EvidenceWriterStorer(t, t.TempDir(), epoch, nil)
	service.AddStorer(dataRetriever.ExecutionResultsUnit, writer)
	service.SetEpochForPutOperation(epoch)

	// The node's earlier native start: the original retention and its
	// separate native window, created and closed before the restart.
	originalService := dataRetriever.NewChainStorer()
	originalPins, err := OpenDRWAFinalityEvidenceRetention(originalService, startup.OriginalDatabasePath,
		pcf.drwaDeploymentIdentity.DB, hash.Size(), startup.Limits, true)
	require.NoError(t, err)
	native := &drwaFinalityEvidence{storage: originalService, retention: originalPins, marshaller: mar, hasher: hash,
		windowValidity: 100, windowTimeFlags: qualWindowTimeFlags(), nativeHistorySelection: selection}
	require.NoError(t, native.installNativeWindow(&config.DRWAInitialProgrammeStartup{OriginalDatabasePath: startup.OriginalDatabasePath},
		pcf.drwaDeploymentIdentity.DB.MaxOpenFiles))
	require.NotNil(t, native.windowStore)
	require.NoError(t, originalService.CloseAll())

	root, err := accounts.RootHash()
	require.NoError(t, err)
	genesis := chain.GetGenesisHeader()
	genesisRaw, err := mar.Marshal(genesis)
	require.NoError(t, err)
	genesisHash := hash.Compute(string(genesisRaw))
	require.NoError(t, pcf.prepareGenesisBlock(map[uint32]data.HeaderHandler{to: genesis}))
	x10SeedSyntheticProvenance(t, pcf, genesis, from, epoch, "valid")
	startup.Persisted = true
	_ = fresh21StorageTestLaterEpochHeaders(t, pcf, accounts)
	pcf.bootstrapComponents.(*mainFactoryMocks.BootstrapComponentsStub).BootstrapParams =
		&bootstrapMocks.BootstrapParamsHandlerMock{EpochCalled: func() uint32 { return epoch }}
	blocks := x10NativeRestartGenesis(t, pcf)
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

	// The registry origin is the settled header's parent at nonce 1, which
	// the settled result (nonce 1) covers. Its timestamp is 1000 ms before
	// the settled frontier, past the 100 ms certificate validity.
	originHash, originResult := x10StoreHistoryHeader(t, service, to, epoch, 1, bootstrapRound-1, genesisHash, root, nil, pcf)
	settledHash, settledResult := x10StoreHistoryHeader(t, service, to, epoch, 2, bootstrapRound, originHash, root, originResult.BaseExecutionResult, pcf)
	settledRaw, err := service.Get(headerUnit, settledHash)
	require.NoError(t, err)
	settled, err := process.UnmarshalHeader(to, mar, settledRaw)
	require.NoError(t, err)
	chain.(interface {
		SetLastExecutionInfo(data.HeaderHandler, data.BaseExecutionResultHandler)
	}).SetLastExecutionInfo(settled, settledResult)
	originRaw, err := service.Get(headerUnit, originHash)
	require.NoError(t, err)
	origin, err := process.UnmarshalHeader(to, mar, originRaw)
	require.NoError(t, err)
	forks := []process.ForkDetector{&x10RevisionForkDetector{ForkDetector: &processMocks.ForkDetectorStub{
		GetHighestSettledBlockInfoCalled: func() (uint64, []byte) { return settled.GetNonce(), settledHash }}}}

	handler, err := pcf.newDRWAFinalityImport(accounts, validator, forks...)
	require.NoError(t, err)
	importer := handler.(*drwa.FinalityImport)
	registry := pcf.drwaShardRegistrySource.(*drwa.ShardRegistry)
	require.NoError(t, importer.BindRegistrySettlement(registry, startup.Minimum.MaxEverTokens))
	source := importer.EvidenceRetention().(*drwaFinalityEvidence)

	// The persisted-start shape the audit names.
	require.NotNil(t, source.persistedRegistryShard)
	require.Equal(t, to, *source.persistedRegistryShard)
	require.NotNil(t, source.windowStore, "the persisted start reopens the separate native window")
	require.Nil(t, source.registryOrigins, "a persisted start binds no live registry-origin reader")
	require.NotNil(t, source.persistedRegistryOrigins)
	require.NotNil(t, source.registryLastUse)
	require.EqualValues(t, 100, source.windowValidity)

	realOrigins := source.persistedRegistryOrigins
	reads := 0
	source.persistedRegistryOrigins = func(got []byte) (map[string]struct{}, error) {
		reads++
		members, readErr := realOrigins(got)
		if readErr != nil || mode != "confirmed" {
			return members, readErr
		}
		// Labelled synthetic registry membership of the retained origin.
		confirmed := map[string]struct{}{string(originHash): {}}
		for k := range members {
			confirmed[k] = struct{}{}
		}
		return confirmed, nil
	}
	if mode == "registry-history-unknown" {
		// The registry snapshot cannot authenticate the settled header's
		// history: its parent's execution result is absent.
		store, storeErr := service.GetStorer(dataRetriever.ExecutionResultsUnit)
		require.NoError(t, storeErr)
		require.NoError(t, store.RemoveFromCurrentEpoch(originHash))
		_, _, snapshotErr := source.registryWindowSnapshot(settled, settledHash)
		require.ErrorIs(t, snapshotErr, drwa.ErrFinalityImport)
	} else {
		require.NoError(t, source.RegistrySettlementReady())
	}

	proof, err := mar.Marshal(&block.HeaderProof{HeaderHash: originHash, HeaderNonce: 1, HeaderRound: bootstrapRound - 1, HeaderEpoch: epoch, HeaderShardId: to})
	require.NoError(t, err)
	require.NoError(t, source.PinNativeWindowRecord(headerUnit, origin, originHash, originRaw, nil, nil))
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.ProofsUnit, origin, originHash, proof, nil, nil))
	for unit, raw := range map[dataRetriever.UnitType][]byte{headerUnit: originRaw, dataRetriever.ProofsUnit: proof} {
		got, readErr := source.windowStore.read(unit, originHash, &originEpoch)
		require.NoError(t, readErr)
		require.Equal(t, raw, got)
	}

	require.NoError(t, source.AdvanceNativeWindow(settled, settledHash))

	retained := map[dataRetriever.UnitType][]byte{headerUnit: originRaw, dataRetriever.ProofsUnit: proof}
	switch mode {
	case "confirmed":
		// Archived under the registry consumer, as on a native start.
		for unit, raw := range retained {
			got, readErr := source.retention.read(unit, epoch, originHash)
			require.NoError(t, readErr, "a registry-confirmed origin must survive the prune (unit %v)", unit)
			require.Equal(t, raw, got)
			i, found := source.retention.position(unit, originHash)
			require.True(t, found)
			require.Equal(t, [][]byte{source.registryConsumer(originHash)}, source.retention.entries[i].Consumers)
			_, readErr = source.windowStore.read(unit, originHash, &originEpoch)
			require.ErrorIs(t, readErr, storage.ErrKeyNotFound, "the window reference moved to the registry class")
		}
		gotHeader, readErr := source.Header(to, originHash)
		require.NoError(t, readErr)
		gotRaw, readErr := mar.Marshal(gotHeader)
		require.NoError(t, readErr)
		require.Equal(t, originRaw, gotRaw)
		gotProof, readErr := source.Proof(to, originHash)
		require.NoError(t, readErr)
		gotProofRaw, readErr := mar.Marshal(gotProof)
		require.NoError(t, readErr)
		require.Equal(t, proof, gotProofRaw)
	case "unconfirmed":
		// No registry member: released exactly as before, nothing archived.
		for unit := range retained {
			_, readErr := source.retention.read(unit, epoch, originHash)
			require.ErrorIs(t, readErr, storage.ErrKeyNotFound)
			_, readErr = source.windowStore.read(unit, originHash, &originEpoch)
			require.ErrorIs(t, readErr, storage.ErrKeyNotFound)
		}
		require.EqualValues(t, settled.(*block.HeaderV3).TimestampMs, source.windowFrontier)
	case "registry-history-unknown":
		// The registry disposition is unknown: withhold every release, as
		// the legacy journal does, and keep the native window frontier.
		for unit, raw := range retained {
			got, readErr := source.windowStore.read(unit, originHash, &originEpoch)
			require.NoError(t, readErr, "an origin of unknown registry disposition must not be pruned (unit %v)", unit)
			require.Equal(t, raw, got)
			_, readErr = source.retention.read(unit, epoch, originHash)
			require.ErrorIs(t, readErr, storage.ErrKeyNotFound)
		}
		require.Less(t, source.windowFrontier, settled.(*block.HeaderV3).TimestampMs)
	}
	if mode != "registry-history-unknown" {
		// The window advance classified the origin through the persisted
		// snapshot at the settled header (reused from the readiness read).
		require.Positive(t, reads)
		require.NotNil(t, source.persistedRegistryProof)
		require.Equal(t, settled.GetNonce(), source.persistedRegistryProof.headNonce)
		_, member := source.persistedRegistryProof.origins[string(originHash)]
		require.Equal(t, mode == "confirmed", member)
	}
	require.Zero(t, accounts.JournalLen())
}
