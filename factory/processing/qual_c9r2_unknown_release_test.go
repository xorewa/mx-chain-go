package processing

import (
	"errors"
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
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// C9 round 2 (audit c7 7f6988391ca5 F1): a persisted shard that holds a
// registry pin and then meets an unknown registry snapshot must keep every
// pin, release nothing and record no native window fault. The legacy
// journal had the same stop; its persisted node is built here from the same
// real components as TestQualC9PersistedSeparateWindowKeepsRegistryOrigins,
// without the separate native-history selection. Registry membership of
// the origin is the same labelled synthetic addition to the real reader.
func TestQualC9R2PersistedLegacyJournalPinnedThenUnknown(t *testing.T) {
	n := qualC9R2PersistedNode(t, false)
	source := n.source
	require.Nil(t, source.windowStore, "the legacy journal layout")
	require.NoError(t, source.RegistrySettlementReady())
	require.NoError(t, source.PinNativeWindowRecord(n.headerUnit, n.origin, n.originHash, n.originRaw, nil, nil))
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.ProofsUnit, n.origin, n.originHash, n.proof, nil, nil))
	require.NoError(t, source.AdvanceNativeWindow(n.settled, n.settledHash))
	for unit := range n.retained() {
		i, found := source.retention.position(unit, n.originHash)
		require.True(t, found)
		require.Equal(t, [][]byte{source.registryConsumer(n.originHash)}, source.retention.entries[i].Consumers,
			"the legacy journal converts the window reference to the registry class")
	}
	frontier := source.windowFrontier

	// The registry disposition becomes unknown with the registry pin present.
	source.persistedRegistryProof = nil
	require.NoError(t, n.results.RemoveFromCurrentEpoch(n.originHash))
	_, _, snapshotErr := source.registryWindowSnapshot(n.settled, n.settledHash)
	require.ErrorIs(t, snapshotErr, drwa.ErrFinalityImport)
	advanceErr := source.AdvanceNativeWindow(n.settled, n.settledHash)
	stopped := ""
	source.stopNode = func(description string) { stopped = description }
	source.parkNativeWindow = func() {}
	if advanceErr != nil {
		source.RecordNativeWindowFault(&process.DRWANativeWindowFault{Operation: "advance settled window", SelfShard: 0, HeaderShard: 0,
			Epoch: 2, Round: n.settled.GetRound(), Nonce: n.settled.GetNonce(), Err: advanceErr})
	}
	require.Empty(t, stopped, "unknown registry disposition must not stop the node")
	require.NoError(t, advanceErr, "unknown registry disposition keeps every pin without a fault")
	for unit, raw := range n.retained() {
		got, err := source.retention.read(unit, 2, n.originHash)
		require.NoError(t, err, "the registry-pinned origin must stay (unit %v)", unit)
		require.Equal(t, raw, got)
	}
	require.Equal(t, frontier, source.windowFrontier)
	require.Nil(t, source.windowFault)
}

// A genuine retention-store fault on the same persisted node still stops it:
// the unknown hold covers the registry snapshot's own refusal only.
func TestQualC9R2PersistedUnknownKeepsStoreFaultStop(t *testing.T) {
	for _, separate := range []bool{false, true} {
		name := "legacy"
		if separate {
			name = "separate"
		}
		t.Run(name, func(t *testing.T) {
			n := qualC9R2PersistedNode(t, separate)
			source := n.source
			require.NoError(t, source.PinNativeWindowRecord(n.headerUnit, n.origin, n.originHash, n.originRaw, nil, nil))
			require.NoError(t, n.results.RemoveFromCurrentEpoch(n.originHash))
			injected := errors.New("labelled synthetic retention store fault")
			if separate {
				source.windowStore.failure = injected
			} else {
				source.retention.failure = injected
			}
			err := source.AdvanceNativeWindow(n.settled, n.settledHash)
			require.ErrorIs(t, err, injected)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
		})
	}
}

// F5: the release-deferral branch of the separate window. The reconcile
// finds no expired local origin, the prune uses the current selection, and
// the registry release meets a settled selection that advanced past the
// given header. The frontier advances, the release is deferred and the
// registry pin stays; a deferral beyond one certificate validity refuses.
func TestQualC9R2SeparateReleaseDeferral(t *testing.T) {
	f := newQualC9R2Window(t, true)
	pin := f.registryPin(t)
	settled, settledHash := f.settled(150, 1000+f.e.windowValidity+1)
	f.selectedNonce, f.selected = 151, f.e.hasher.Compute("labelled synthetic newer settled header")
	require.NoError(t, f.e.AdvanceNativeWindow(settled, settledHash))
	require.EqualValues(t, settled.TimestampMs, f.e.windowFrontier, "the prune used a current selection")
	require.EqualValues(t, settled.TimestampMs, f.e.settledDeferredSince, "only the registry release is deferred")
	f.requirePinned(t, pin)

	later, laterHash := f.settled(152, settled.TimestampMs+f.e.windowValidity+1)
	f.selectedNonce = 153
	err := f.e.AdvanceNativeWindow(later, laterHash)
	require.Error(t, err, "a release deferred for more than the certificate validity refuses")
	require.Equal(t, "advance frontier / release registry origins", nativeWindowSteps(err))
	f.requirePinned(t, pin)
}

// F5: the prune-error return. A store fault of the separate history while
// pruning is the store's own step (owner entry 326): confined, degraded.
func TestQualC9R2SeparatePruneStoreFault(t *testing.T) {
	f := newQualC9R2Window(t, false)
	origin := &block.HeaderV3{Nonce: 13, Round: 19, Epoch: 3, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	hash := f.e.hasher.Compute(string(f.encode(t, origin)))
	require.NoError(t, f.e.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, origin, hash, f.encode(t, origin), nil, nil))
	frontier := f.e.windowFrontier
	injected := errors.New("labelled synthetic history store fault")
	f.e.windowStore.failure = injected
	settled, settledHash := f.settled(150, 1000+f.e.windowValidity+1)
	err := f.e.AdvanceNativeWindow(settled, settledHash)
	require.ErrorIs(t, err, injected)
	require.Equal(t, "advance frontier / prune history", nativeWindowSteps(err))
	require.True(t, nativeHistoryFaultConfined(err), "a history store step is confined (entry 326)")
	require.Equal(t, frontier, f.e.windowFrontier)
	f.e.windowStore.failure = nil
	got, err := f.e.windowStore.read(dataRetriever.BlockHeaderUnit, hash, &origin.Epoch)
	require.NoError(t, err)
	require.Equal(t, f.encode(t, origin), got)
}

type qualC9R2Window struct {
	e             *drwaFinalityEvidence
	selectedNonce uint64
	selected      []byte
}

func newQualC9R2Window(t *testing.T, registry bool) *qualC9R2Window {
	const validity = uint64(596000)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	f := &qualC9R2Window{}
	dir := t.TempDir()
	service := dataRetriever.NewChainStorer()
	t.Cleanup(func() { _ = service.CloseAll() })
	limits := qualEvidenceLimits()
	limits.AggregateBytes = 8192
	pins, err := openDRWAFinalityEvidenceRetention(service, dir, qualEvidenceDBConfig(), hasher.Size(), limits, true)
	require.NoError(t, err)
	f.e = &drwaFinalityEvidence{storage: service, marshaller: mar, hasher: hasher, retention: pins, windowValidity: validity, windowTimeFlags: qualWindowTimeFlags(),
		history: &nativeAcceptedHistory{shard: 0, registrationSettledHead: func() (uint64, []byte) { return f.selectedNonce, f.selected }}}
	f.e.nativeHistorySelection = config.DRWANativeHistoryLimits{Bytes: 8192, Entries: 16}
	require.NoError(t, f.e.installNativeWindow(&config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir}, qualEvidenceDBConfig().MaxOpenFiles))
	if registry {
		// Labelled synthetic registry readers at the settled result root.
		require.NoError(t, f.e.BindRegistryOriginRetention(func([]byte) (map[string]struct{}, error) { return map[string]struct{}{}, nil }))
		require.NoError(t, f.e.BindRegistryLastUse(func([]byte) (map[string]struct{}, error) { return map[string]struct{}{}, nil }))
	}
	return f
}

func (f *qualC9R2Window) encode(t *testing.T, v interface{}) []byte {
	raw, err := f.e.marshaller.Marshal(v)
	require.NoError(t, err)
	return raw
}

func (f *qualC9R2Window) settled(nonce, ms uint64) (*block.HeaderV3, []byte) {
	h := &block.HeaderV3{Nonce: nonce, Round: nonce + 1, Epoch: 4, TimestampMs: ms,
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{HeaderNonce: nonce - 1,
			HeaderHash: f.e.hasher.Compute("labelled synthetic last result"), RootHash: f.e.hasher.Compute("labelled synthetic settled root")}}}
	raw, _ := f.e.marshaller.Marshal(h)
	return h, f.e.hasher.Compute(string(raw))
}

// registryPin retains a registry-class reference left by an earlier advance.
func (f *qualC9R2Window) registryPin(t *testing.T) []byte {
	origin := &block.HeaderV3{Nonce: 13, Round: 19, Epoch: 3, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	raw := f.encode(t, origin)
	hash := f.e.hasher.Compute(string(raw))
	require.NoError(t, f.e.RetainNativeRecord(dataRetriever.BlockHeaderUnit, 0, 3, hash, raw, f.e.registryConsumer(hash)))
	return hash
}

func (f *qualC9R2Window) requirePinned(t *testing.T, hash []byte) {
	i, found := f.e.retention.position(dataRetriever.BlockHeaderUnit, hash)
	require.True(t, found)
	require.Equal(t, [][]byte{f.e.registryConsumer(hash)}, f.e.retention.entries[i].Consumers)
}

type qualC9R2Node struct {
	source      *drwaFinalityEvidence
	headerUnit  dataRetriever.UnitType
	results     storage.Storer
	settled     data.HeaderHandler
	settledHash []byte
	origin      data.HeaderHandler
	originHash  []byte
	originRaw   []byte
	proof       []byte
	// settledResult is the settled header's own execution result; store
	// writes a later own-shard header with its result on the node's real
	// storers (C9 round 4).
	settledResult *block.ExecutionResult
	store         func(t *testing.T, nonce, round uint64, prev []byte, prior *block.BaseExecutionResult) ([]byte, data.HeaderHandler, *block.ExecutionResult)
}

func (n *qualC9R2Node) retained() map[dataRetriever.UnitType][]byte {
	return map[dataRetriever.UnitType][]byte{n.headerUnit: n.originRaw, dataRetriever.ProofsUnit: n.proof}
}

// qualC9R2PersistedNode is the persisted shard of
// TestQualC9PersistedSeparateWindowKeepsRegistryOrigins (validator9 shard 1
// -> shard 0 at epoch 2), with the separate window or the legacy journal.
// The retained origin is a labelled synthetic registry member.
func qualC9R2PersistedNode(t *testing.T, separate bool) *qualC9R2Node {
	const from, to, epoch, bootstrapRound = uint32(1), uint32(0), uint32(2), uint64(200)
	accounts := nativeHistoryTestAccounts(t, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	qualSP225PopulateGenesisStore(t, accounts, records, retainedBytes, newRecordsPerEpoch)
	pcf, _, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, to, accounts)
	owner := pcf.data.(*factoryMock.DataComponentsMock)
	chain := owner.Blockchain()
	service := owner.Storage.(*dataRetriever.ChainStorer)
	startup := pcf.drwaInitialProgrammeStartup
	selection := config.DRWANativeHistoryLimits{Bytes: 8388608, Entries: 64}
	if separate {
		startup.Limits.AggregateBytes = 8192
		pcf.drwaInitialProgrammeCompanion.NativeHistory = selection
	}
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

	// The node's earlier native start, created and closed before the restart.
	originalService := dataRetriever.NewChainStorer()
	originalPins, err := OpenDRWAFinalityEvidenceRetention(originalService, startup.OriginalDatabasePath,
		pcf.drwaDeploymentIdentity.DB, hash.Size(), startup.Limits, true)
	require.NoError(t, err)
	if separate {
		native := &drwaFinalityEvidence{storage: originalService, retention: originalPins, marshaller: mar, hasher: hash,
			windowValidity: 100, windowTimeFlags: qualWindowTimeFlags(), nativeHistorySelection: selection}
		require.NoError(t, native.installNativeWindow(&config.DRWAInitialProgrammeStartup{OriginalDatabasePath: startup.OriginalDatabasePath},
			pcf.drwaDeploymentIdentity.DB.MaxOpenFiles))
	}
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

	n := &qualC9R2Node{headerUnit: headerUnit}
	var originResult *block.ExecutionResult
	n.originHash, originResult = x10StoreHistoryHeader(t, service, to, epoch, 1, bootstrapRound-1, genesisHash, root, nil, pcf)
	var settledResult *block.ExecutionResult
	n.settledHash, settledResult = x10StoreHistoryHeader(t, service, to, epoch, 2, bootstrapRound, n.originHash, root, originResult.BaseExecutionResult, pcf)
	settledRaw, err := service.Get(headerUnit, n.settledHash)
	require.NoError(t, err)
	n.settled, err = process.UnmarshalHeader(to, mar, settledRaw)
	require.NoError(t, err)
	chain.(interface {
		SetLastExecutionInfo(data.HeaderHandler, data.BaseExecutionResultHandler)
	}).SetLastExecutionInfo(n.settled, settledResult)
	n.originRaw, err = service.Get(headerUnit, n.originHash)
	require.NoError(t, err)
	n.origin, err = process.UnmarshalHeader(to, mar, n.originRaw)
	require.NoError(t, err)
	n.proof, err = mar.Marshal(&block.HeaderProof{HeaderHash: n.originHash, HeaderNonce: 1, HeaderRound: bootstrapRound - 1, HeaderEpoch: epoch, HeaderShardId: to})
	require.NoError(t, err)
	settledNonce, settledHash := n.settled.GetNonce(), n.settledHash
	forks := []process.ForkDetector{&x10RevisionForkDetector{ForkDetector: &processMocks.ForkDetectorStub{
		GetHighestSettledBlockInfoCalled: func() (uint64, []byte) { return settledNonce, settledHash }}}}

	handler, err := pcf.newDRWAFinalityImport(accounts, validator, forks...)
	require.NoError(t, err)
	importer := handler.(*drwa.FinalityImport)
	registry := pcf.drwaShardRegistrySource.(*drwa.ShardRegistry)
	require.NoError(t, importer.BindRegistrySettlement(registry, startup.Minimum.MaxEverTokens))
	n.source = importer.EvidenceRetention().(*drwaFinalityEvidence)
	require.NotNil(t, n.source.persistedRegistryShard)
	require.Nil(t, n.source.registryOrigins)
	require.NotNil(t, n.source.persistedRegistryOrigins)
	require.Equal(t, separate, n.source.windowStore != nil)

	realOrigins := n.source.persistedRegistryOrigins
	originHash := n.originHash
	n.source.persistedRegistryOrigins = func(got []byte) (map[string]struct{}, error) {
		members, readErr := realOrigins(got)
		if readErr != nil {
			return members, readErr
		}
		// Labelled synthetic registry membership of the retained origin.
		confirmed := map[string]struct{}{string(originHash): {}}
		for k := range members {
			confirmed[k] = struct{}{}
		}
		return confirmed, nil
	}
	n.results, err = service.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	n.settledResult = settledResult
	n.store = func(t *testing.T, nonce, round uint64, prev []byte, prior *block.BaseExecutionResult) ([]byte, data.HeaderHandler, *block.ExecutionResult) {
		digest, result := x10StoreHistoryHeader(t, service, to, epoch, nonce, round, prev, root, prior, pcf)
		raw, getErr := service.Get(headerUnit, digest)
		require.NoError(t, getErr)
		header, decodeErr := process.UnmarshalHeader(to, mar, raw)
		require.NoError(t, decodeErr)
		return digest, header, result
	}
	return n
}
