package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

func TestQualFresh19SP222RegistryWindowRetentionColdReopen(t *testing.T) {
	qualRegistryWindowRetentionColdReopen(t, false)
}

func TestQualR22EXT3SeparateRegistryWindowRetention(t *testing.T) {
	qualRegistryWindowRetentionColdReopen(t, true)
}

func TestQualX71RegistryLastUseDormantWithoutRetention(t *testing.T) {
	// An ordinary node has no DRWA retention class. Installing no reader and
	// advancing no class must leave its native construction path untouched.
	e := &drwaFinalityEvidence{}
	require.NoError(t, e.BindRegistryLastUse(nil))
	require.NoError(t, e.releaseSettledRegistryOrigins(nil, nil))
}

func qualRegistryWindowRetentionColdReopen(t *testing.T, separate bool) {
	t.Helper()
	const validity = uint64(596000)
	localFinalOrdinalRead := errors.New("labelled synthetic local final-ordinal read unavailable")
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	dir := t.TempDir()
	encode := func(v interface{}) []byte {
		t.Helper()
		raw, err := mar.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	registry := &block.HeaderV3{Nonce: 13, Round: 19, Epoch: 3, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	ordinary := &block.HeaderV3{Nonce: 14, Round: 20, Epoch: 3, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	hash, other := hasher.Compute(string(encode(registry))), hasher.Compute(string(encode(ordinary)))
	root := hasher.Compute("labelled synthetic settled account root")
	frontier := &block.HeaderV3{Nonce: 150, Round: 151, Epoch: 4, TimestampMs: 1000 + validity + 1,
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{HeaderNonce: 149, HeaderHash: hasher.Compute("labelled synthetic last result"), RootHash: root}}}
	frontierHash := hasher.Compute(string(encode(frontier)))
	selected := frontierHash
	selectedNonce := frontier.Nonce
	available, confirmed, final, switchSelection, lastUseUnavailable, outsiderFinal := true, true, false, false, false, false
	readers := 0
	open := func(fresh bool) (*drwaFinalityEvidence, *dataRetriever.ChainStorer) {
		t.Helper()
		service := dataRetriever.NewChainStorer()
		limits := qualEvidenceLimits()
		if separate {
			limits.AggregateBytes = 8192
		}
		pins, err := openDRWAFinalityEvidenceRetention(service, dir, qualEvidenceDBConfig(), hasher.Size(), limits, fresh)
		require.NoError(t, err)
		e := &drwaFinalityEvidence{storage: service, marshaller: mar, hasher: hasher, retention: pins, windowValidity: validity, windowTimeFlags: qualWindowTimeFlags(),
			history: &nativeAcceptedHistory{shard: 0, registrationSettledHead: func() (uint64, []byte) { return selectedNonce, selected }}}
		if separate {
			startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir, Persisted: !fresh}
			e.nativeHistorySelection = config.DRWANativeHistoryLimits{Bytes: 8192, Entries: 16}
			require.NoError(t, e.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles))
		}
		// Labelled synthetic selected-root source; the original registry
		// decoder is independently exercised against committed native writer
		// roots in TestQualSP222RegistryPendingSettlementAndPaidRedrive.
		require.NoError(t, e.BindRegistryOriginRetention(func(got []byte) (map[string]struct{}, error) {
			readers++
			require.Equal(t, root, got)
			if !available {
				return nil, vm.ErrDRWAExecution
			}
			if !confirmed {
				return map[string]struct{}{}, nil
			}
			return map[string]struct{}{string(hash): {}}, nil
		}))
		require.NoError(t, e.BindRegistryLastUse(func(got []byte) (map[string]struct{}, error) {
			require.Equal(t, root, got)
			if lastUseUnavailable {
				return nil, vm.DRWALocalRecordFault("registry final ordinal", localFinalOrdinalRead)
			}
			if switchSelection {
				selected = other
			}
			if !final {
				return map[string]struct{}{}, nil
			}
			if outsiderFinal {
				return map[string]struct{}{string(other): {}}, nil
			}
			return map[string]struct{}{string(hash): {}}, nil
		}))
		return e, service
	}
	e, service := open(true)
	require.ErrorIs(t, e.BindRegistryLastUse(nil), drwa.ErrFinalityImport,
		"a live native class cannot replace its last-use reader")
	proof := encode(&block.HeaderProof{HeaderHash: hash, HeaderNonce: 13, HeaderRound: 19, HeaderEpoch: 3})
	result := encode(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: 13, HeaderRound: 19, HeaderEpoch: 3}})
	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, registry, hash, encode(registry), nil, nil))
	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.ProofsUnit, registry, hash, proof, nil, nil))
	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.ExecutionResultsUnit, registry, hash, result, nil, nil))
	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, ordinary, other, encode(ordinary), nil, nil))
	pre, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	selected = other
	require.ErrorIs(t, e.AdvanceNativeWindow(frontier, frontierHash), vm.ErrDRWAExecution)
	got, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, pre, got)
	require.Zero(t, readers)
	selected = frontierHash
	available = false
	require.ErrorIs(t, e.AdvanceNativeWindow(frontier, frontierHash), vm.ErrDRWAExecution)
	got, err = e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, pre, got)
	available = true
	// Native settlement can lag execution. A root that does not yet cover
	// these origins cannot convert a window reference to a class reference
	// or release it. This is a labelled synthetic settled-header supplier.
	lagged := &block.HeaderV3{Nonce: 149, Round: 150, Epoch: 4, TimestampMs: frontier.TimestampMs,
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{HeaderNonce: 12, HeaderHash: hasher.Compute("labelled earlier result"), RootHash: root}}}
	laggedHash := hasher.Compute(string(encode(lagged)))
	selected, selectedNonce, confirmed = laggedHash, lagged.Nonce, false
	require.NoError(t, e.AdvanceNativeWindow(lagged, laggedHash))
	got, err = e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, pre, got)
	if separate {
		raw, err := e.windowStore.read(dataRetriever.ProofsUnit, hash, &registry.Epoch)
		require.NoError(t, err)
		require.Equal(t, proof, raw)
		_, err = e.retention.read(dataRetriever.ProofsUnit, 3, hash)
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
	}
	selected, selectedNonce, confirmed = frontierHash, frontier.Nonce, true
	if separate {
		t.Run("archive refuses an unreadable retained origin", func(t *testing.T) {
			key := nativeWindowKey(dataRetriever.BlockHeaderUnit, hash)
			original, err := e.windowStore.db.Get(key, nil)
			require.NoError(t, err)
			require.NoError(t, e.windowStore.db.Put(key, []byte{1}, &opt.WriteOptions{Sync: true}))
			defer func() { require.NoError(t, e.windowStore.db.Put(key, original, &opt.WriteOptions{Sync: true})) }()
			err = e.AdvanceNativeWindow(frontier, frontierHash)
			// Lane I2 I1: the site's vm creator; node-local with the cause kept.
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			require.ErrorIs(t, err, errNativeWindowConflict)
			got, err := e.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			require.Equal(t, pre, got)
			require.Equal(t, lagged.TimestampMs, e.windowFrontier)
			retained, err := e.windowStore.read(dataRetriever.ProofsUnit, hash, &registry.Epoch)
			require.NoError(t, err)
			require.Equal(t, proof, retained)
		})
		t.Run("archive preserves retained bytes if the writer decoder refuses", func(t *testing.T) {
			injected := errors.New("native writer already retained but decoder unavailable")
			hits := 0
			e.marshaller = &r24S04HistoryCodec{Marshalizer: mar, decodeBytes: encode(registry), fault: injected, hits: &hits}
			defer func() { e.marshaller = mar }()
			err := e.AdvanceNativeWindow(frontier, frontierHash)
			// Lane I2 I1: the site's vm creator; node-local with the cause kept.
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			require.ErrorIs(t, err, injected)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			// The native decoder tries V3, V2 and V1 for this exact
			// byte sequence. All candidates hit the same native fault.
			require.Equal(t, 3, hits)
			got, err := e.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			require.Equal(t, pre, got)
			require.Equal(t, lagged.TimestampMs, e.windowFrontier)
			retained, err := e.windowStore.read(dataRetriever.BlockHeaderUnit, hash, &registry.Epoch)
			require.NoError(t, err)
			require.Equal(t, encode(registry), retained)
		})
	}
	require.NoError(t, e.AdvanceNativeWindow(frontier, frontierHash))
	// A native writer arriving beyond the rolling boundary is classified
	// against the same settled root, not treated as a positive window read.
	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.ProofsUnit, registry, hash, proof, frontier, frontierHash))
	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, ordinary, other, encode(ordinary), frontier, frontierHash))
	_, err = qualReadNativeWindowRecord(t, e, dataRetriever.BlockHeaderUnit, registry, hash, frontier, frontierHash)
	require.ErrorIs(t, err, drwa.ErrRetainedMetaOutsideWindow)
	require.NoError(t, service.CloseAll())
	e, service = open(false)
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
	for _, item := range []struct {
		unit dataRetriever.UnitType
		raw  []byte
	}{{dataRetriever.BlockHeaderUnit, encode(registry)}, {dataRetriever.ProofsUnit, proof}, {dataRetriever.ExecutionResultsUnit, result}} {
		raw, err := e.retention.read(item.unit, 3, hash)
		require.NoError(t, err)
		require.Equal(t, item.raw, raw)
		i, found := e.retention.position(item.unit, hash)
		require.True(t, found)
		require.Equal(t, [][]byte{e.registryConsumer(hash)}, e.retention.entries[i].Consumers)
	}
	gotHeader, err := e.Header(0, hash)
	require.NoError(t, err)
	require.Equal(t, encode(registry), encode(gotHeader))
	gotProof, err := e.Proof(0, hash)
	require.NoError(t, err)
	require.Equal(t, proof, encode(gotProof))
	gotResult, err := e.ExecutionResult(hash, 3)
	require.NoError(t, err)
	require.Equal(t, result, gotResult)
	_, err = e.retention.read(dataRetriever.BlockHeaderUnit, 3, other)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Len(t, e.retention.entries, 3)
	if separate {
		for _, key := range [][]byte{hash, other} {
			raw, err := e.windowStore.read(dataRetriever.BlockHeaderUnit, key, nil)
			require.ErrorIs(t, err, storage.ErrKeyNotFound)
			require.Nil(t, raw)
		}
	}
	otherConsumer := hasher.Compute("independent native reader")
	require.NoError(t, e.RetainNativeRecord(dataRetriever.ProofsUnit, 0, 3, hash, proof, otherConsumer))
	lastUseUnavailable = true
	beforeLastUse, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	err = e.releaseSettledRegistryOrigins(frontier, frontierHash)
	require.ErrorIs(t, err, vm.ErrDRWAExecution,
		"an unavailable authenticated final-ordinal reader must retain its local class")
	require.ErrorIs(t, err, localFinalOrdinalRead)
	require.NotErrorIs(t, err, drwa.ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	afterLastUse, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, beforeLastUse, afterLastUse)
	lastUseUnavailable = false
	final, outsiderFinal = true, true
	err = e.releaseSettledRegistryOrigins(frontier, frontierHash)
	require.ErrorIs(t, err, drwa.ErrFinalityImport,
		"a final ordinal outside the complete native origin set cannot release a pin")
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	afterLastUse, err = e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, beforeLastUse, afterLastUse)
	final, outsiderFinal = false, false
	selected = other
	require.Error(t, e.releaseSettledRegistryOrigins(frontier, frontierHash),
		"a selected header from another branch cannot release the registry class")
	selected = frontierHash
	// A committed registry root that still has a pending member preserves
	// every class pin across the cold reopen. The selected final ordinal
	// event then releases only this class's three native references.
	final = true
	switchSelection = true
	require.Error(t, e.AdvanceNativeWindow(frontier, frontierHash), "a changed native selector cannot release the class pin")
	switchSelection = false
	selected = frontierHash
	require.Len(t, e.retention.entries, 3)
	require.NoError(t, e.AdvanceNativeWindow(frontier, frontierHash))
	for _, unit := range []dataRetriever.UnitType{dataRetriever.BlockHeaderUnit, dataRetriever.ExecutionResultsUnit} {
		_, err := e.retention.read(unit, 3, hash)
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
	}
	retainedProof, err := e.retention.read(dataRetriever.ProofsUnit, 3, hash)
	require.NoError(t, err)
	require.Equal(t, proof, retainedProof)
	i, found := e.retention.position(dataRetriever.ProofsUnit, hash)
	require.True(t, found)
	require.Equal(t, [][]byte{otherConsumer}, e.retention.entries[i].Consumers)
}
