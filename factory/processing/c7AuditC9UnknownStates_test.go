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

// C7 audit (independent) of C9 a6cf85c7498a: cases the producer did not cover.
func TestC7AuditC9PersistedSeparateWindowUnknownStates(t *testing.T) {
	for _, mode := range []string{"c7-unknown-then-known", "c7-pinned-then-unknown"} {
		t.Run(mode, func(t *testing.T) {
			c7AuditC9PersistedSeparateWindow(t, mode)
		})
	}
}

func c7AuditC9PersistedSeparateWindow(t *testing.T, mode string) {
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
		if readErr != nil || mode != "c7-pinned-then-unknown" {
			return members, readErr
		}
		// Labelled synthetic registry membership of the retained origin.
		confirmed := map[string]struct{}{string(originHash): {}}
		for k := range members {
			confirmed[k] = struct{}{}
		}
		return confirmed, nil
	}
	resultStore, storeErr := service.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, storeErr)
	originResultRaw, getErr := resultStore.Get(originHash)
	require.NoError(t, getErr)
	if mode == "c7-unknown-then-known" {
		require.NoError(t, resultStore.RemoveFromCurrentEpoch(originHash))
		_, _, snapshotErr := source.registryWindowSnapshot(settled, settledHash)
		require.ErrorIs(t, snapshotErr, drwa.ErrFinalityImport)
	} else {
		require.NoError(t, source.RegistrySettlementReady())
	}

	proof, err := mar.Marshal(&block.HeaderProof{HeaderHash: originHash, HeaderNonce: 1, HeaderRound: bootstrapRound - 1, HeaderEpoch: epoch, HeaderShardId: to})
	require.NoError(t, err)
	require.NoError(t, source.PinNativeWindowRecord(headerUnit, origin, originHash, originRaw, nil, nil))
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.ProofsUnit, origin, originHash, proof, nil, nil))
	retained := map[dataRetriever.UnitType][]byte{headerUnit: originRaw, dataRetriever.ProofsUnit: proof}

	require.NoError(t, source.AdvanceNativeWindow(settled, settledHash))
	switch mode {
	case "c7-pinned-then-unknown":
		for unit := range retained {
			i, found := source.retention.position(unit, originHash)
			require.True(t, found)
			require.Equal(t, [][]byte{source.registryConsumer(originHash)}, source.retention.entries[i].Consumers)
		}
		// C7: the registry disposition becomes unknown after the origin was
		// archived under the registry consumer (the cached proof is dropped
		// and the parent's execution result is absent, as in the producer's
		// unknown mode). The documented contract: keep everything, no fault.
		source.persistedRegistryProof = nil
		require.NoError(t, resultStore.RemoveFromCurrentEpoch(originHash))
		_, _, snapshotErr := source.registryWindowSnapshot(settled, settledHash)
		require.ErrorIs(t, snapshotErr, drwa.ErrFinalityImport)
		advanceErr := source.AdvanceNativeWindow(settled, settledHash)
		t.Logf("C7 second advance with a registry pin and unknown disposition: err=%v steps=%s", advanceErr, nativeWindowSteps(advanceErr))
		for unit, raw := range retained {
			got, readErr := source.retention.read(unit, epoch, originHash)
			require.NoError(t, readErr, "the registry-pinned origin must stay (unit %v)", unit)
			require.Equal(t, raw, got)
		}
		// Route the refusal exactly as the block processor does
		// (process/block/drwaFinalityImport.go advanceNativeWindow).
		stopped := ""
		source.stopNode = func(description string) { stopped = description }
		source.parkNativeWindow = func() {}
		if advanceErr != nil {
			source.RecordNativeWindowFault(&process.DRWANativeWindowFault{Operation: "advance settled window", SelfShard: to, HeaderShard: to,
				Epoch: epoch, Round: settled.GetRound(), Nonce: settled.GetNonce(), Err: advanceErr})
		}
		t.Logf("C7 production routing of that refusal: confined=%v stopNode=%q", nativeHistoryFaultConfined(advanceErr), stopped)
		require.Empty(t, stopped, "unknown registry disposition must not stop the node")
		require.NoError(t, advanceErr, "unknown registry disposition with a registry pin present must keep everything without a fault")
	case "c7-unknown-then-known":
		for unit, raw := range retained {
			got, readErr := source.windowStore.read(unit, originHash, &originEpoch)
			require.NoError(t, readErr)
			require.Equal(t, raw, got)
		}
		frontierBefore := source.windowFrontier
		require.Less(t, frontierBefore, settled.(*block.HeaderV3).TimestampMs)
		// C7: the history becomes authenticable again; the next advance at
		// the same settled header must reconcile and release the
		// unconfirmed origin and move the frontier (recovery, bound).
		require.NoError(t, resultStore.Put(originHash, originResultRaw))
		require.NoError(t, source.AdvanceNativeWindow(settled, settledHash))
		for unit := range retained {
			_, readErr := source.windowStore.read(unit, originHash, &originEpoch)
			require.ErrorIs(t, readErr, storage.ErrKeyNotFound, "recovered snapshot releases the unconfirmed origin (unit %v)", unit)
			_, readErr = source.retention.read(unit, epoch, originHash)
			require.ErrorIs(t, readErr, storage.ErrKeyNotFound)
		}
		require.EqualValues(t, settled.(*block.HeaderV3).TimestampMs, source.windowFrontier)
	}
	require.Zero(t, accounts.JournalLen())
}
