package processing

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	marshallerMock "github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// S67-SYN-1 selects 100 committed records and 65,536 retained bytes. The
// proposed additional R1 checkpoint mapping uses two native records per
// executed checkpoint and at most fifty simultaneous roots. This exercises
// the exact durable owner at that bound; X65 must review the mapping before
// it becomes a selected protected-child resource value.
func TestQualX60S67NativeRetainedCheckpointMaximumInputMeasurement(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	service := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
	pins, err := OpenDRWAFinalityEvidenceRetention(service, t.TempDir(), qualEvidenceDBConfig(), hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 65_536}, true)
	require.NoError(t, err)
	type owned struct{ hash, consumer []byte }
	all := make([]owned, 0, 51)
	var exactBytes uint64
	for i := 1; i <= 51; i++ {
		epoch := uint32(i)
		headerRaw, encodeErr := mar.Marshal(&block.HeaderV3{ShardID: 0, Epoch: epoch, Nonce: uint64(i), Round: uint64(i),
			LastExecutionResult: &block.ExecutionResultInfo{}})
		require.NoError(t, encodeErr)
		hash := hasher.Compute(string(headerRaw))
		resultRaw, encodeErr := mar.Marshal(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: hash, HeaderNonce: uint64(i), HeaderRound: uint64(i), HeaderEpoch: epoch,
			RootHash: hasher.Compute(string([]byte{byte(i)})),
		}})
		require.NoError(t, encodeErr)
		consumer := hasher.Compute("S67 checkpoint class:" + string([]byte{byte(i)}))
		claim, retainErr := pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw, consumer)
		require.NoError(t, retainErr)
		require.Equal(t, epoch, claim.Epoch)
		exactBytes += uint64(len(headerRaw) + len(resultRaw))
		all = append(all, owned{hash: hash, consumer: consumer})
		if i == 50 {
			source := func() ([]ProtectedCheckpointClaim, error) {
				return pins.NativeProtectedCheckpointClaims(mar, hasher, 0)
			}
			claims, sourceErr := source()
			require.NoError(t, sourceErr)
			require.Len(t, claims, 50)
			read := pins.RetainedProtectedCheckpoints(source, mar, hasher, 0, 50, exactBytes)
			roots, readErr := read()
			require.NoError(t, readErr)
			require.Len(t, roots, 50)
			_, readErr = pins.RetainedProtectedCheckpoints(source, mar, hasher, 0, 49, exactBytes)()
			require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
			_, readErr = pins.RetainedProtectedCheckpoints(source, mar, hasher, 0, 50, exactBytes-1)()
			require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
			t.Logf("S67-SYN-1 R1 specimen retained owner: checkpoint_roots=50 native_records=100 exact_raw_bytes=%d", exactBytes)
		}
	}
	source := func() ([]ProtectedCheckpointClaim, error) {
		return pins.NativeProtectedCheckpointClaims(mar, hasher, 0)
	}
	_, err = pins.RetainedProtectedCheckpoints(source, mar, hasher, 0, 50, 65_536)()
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "a 51st pair cannot be admitted by a 50-checkpoint state bound")
	require.ErrorIs(t, pins.bindProtectedCheckpointLimit(0), drwa.ErrFinalityImport)
	require.ErrorIs(t, pins.bindProtectedCheckpointLimit(50), drwa.ErrFinalityImport,
		"a complete native owner above the chosen ceiling cannot be bound")
	_, err = pins.NativeProtectedChildCheckpoints(source, mar, hasher, 0, 32, 50, 8<<20)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "an overfull durable owner cannot be installed")
	require.NoError(t, pins.ReleaseProtectedCheckpoint(0, all[50].hash, all[50].consumer))
	_, err = pins.NativeProtectedChildCheckpoints(source, mar, hasher, 0, 32, 50, 8<<20)
	require.NoError(t, err)
	_, err = pins.NativeProtectedChildCheckpoints(source, mar, hasher, 0, 32, 51, 8<<20)
	require.ErrorIs(t, err, drwa.ErrFinalityImport,
		"a second state owner cannot silently widen the installed checkpoint ceiling")
	require.Equal(t, 50, pins.maxProtectedCheckpoints)
	require.ErrorIs(t, pins.bindProtectedCheckpointLimit(49), drwa.ErrFinalityImport,
		"a bound owner cannot change its checkpoint ceiling")
	read := pins.RetainedProtectedCheckpoints(source, mar, hasher, 0, 50, 65_536)
	got, err := read()
	require.NoError(t, err)
	require.Len(t, got, 50)
}

func TestQualX60RetainedCheckpointJournalRejectsMalformedClassMetadata(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	service := dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, service.CloseAll()) }()
	pins, err := OpenDRWAFinalityEvidenceRetention(service, t.TempDir(), qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	root := hasher.Compute("journal root")
	headerRaw, err := mar.Marshal(&block.Header{ShardID: 0, Nonce: 0, RootHash: root})
	require.NoError(t, err)
	consumer := hasher.Compute("journal class")
	claim, err := pins.RetainGenesisCheckpoint(mar, hasher, 0, headerRaw, consumer)
	require.NoError(t, err)
	before := append([]finalityEvidencePin(nil), pins.entries...)
	for name, change := range map[string]func(*finalityEvidencePin){
		"missing class consumer":   func(entry *finalityEvidencePin) { entry.ProtectedConsumers = [][]byte{hasher.Compute("absent")} },
		"duplicate class consumer": func(entry *finalityEvidencePin) { entry.ProtectedConsumers = [][]byte{consumer, consumer} },
		"result labelled genesis":  func(entry *finalityEvidencePin) { entry.Unit = dataRetriever.ExecutionResultsUnit },
		"unpaired execution class": func(entry *finalityEvidencePin) { entry.ProtectedGenesis = false },
	} {
		t.Run(name, func(t *testing.T) {
			entry := before[0]
			change(&entry)
			raw, encodeErr := json.Marshal([]finalityEvidencePin{entry})
			require.NoError(t, encodeErr)
			require.ErrorIs(t, pins.decode(raw), drwa.ErrFinalityImport)
			require.Equal(t, before, pins.entries)
		})
	}
	for name, makeEntries := range map[string]func() []finalityEvidencePin{
		"genesis with result": func() []finalityEvidencePin {
			result := before[0]
			result.Unit = dataRetriever.ExecutionResultsUnit
			result.ProtectedGenesis = false
			return []finalityEvidencePin{before[0], result}
		},
		"unpaired result": func() []finalityEvidencePin {
			result := before[0]
			result.Unit = dataRetriever.ExecutionResultsUnit
			result.ProtectedGenesis = false
			return []finalityEvidencePin{result}
		},
		"duplicate header units": func() []finalityEvidencePin {
			meta := before[0]
			meta.Unit = dataRetriever.MetaBlockUnit
			return []finalityEvidencePin{before[0], meta}
		},
		"paired epoch mismatch": func() []finalityEvidencePin {
			header := before[0]
			header.ProtectedGenesis = false
			result := header
			result.Unit = dataRetriever.ExecutionResultsUnit
			result.Epoch++
			return []finalityEvidencePin{header, result}
		},
	} {
		t.Run(name, func(t *testing.T) {
			entries := makeEntries()
			sort.Slice(entries, func(i, j int) bool { return finalityPinCompare(entries[i], entries[j]) < 0 })
			raw, encodeErr := json.Marshal(entries)
			require.NoError(t, encodeErr)
			require.ErrorIs(t, pins.decode(raw), drwa.ErrFinalityImport)
			require.Equal(t, before, pins.entries)
		})
	}
	require.NoError(t, pins.ReleaseGenesisCheckpoint(0, claim.HeaderHash, consumer))
}

func TestQualX60RetainedProtectedCheckpointColdReopen(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	path := t.TempDir()
	service := dataRetriever.NewChainStorer()
	pins, err := OpenDRWAFinalityEvidenceRetention(service, path, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	root := hasher.Compute("cold checkpoint root")
	headerRaw, err := mar.Marshal(&block.HeaderV3{ShardID: 0, Epoch: 2, Nonce: 3, Round: 4,
		LastExecutionResult: &block.ExecutionResultInfo{}})
	require.NoError(t, err)
	hash := hasher.Compute(string(headerRaw))
	resultRaw, err := mar.Marshal(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderNonce: 3, HeaderRound: 4, HeaderEpoch: 2, RootHash: root,
	}})
	require.NoError(t, err)
	consumer := hasher.Compute("cold checkpoint class")
	claim, err := pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw, consumer)
	require.NoError(t, err)
	require.NoError(t, service.CloseAll())
	reopenedService := dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, reopenedService.CloseAll()) }()
	reopened, err := OpenDRWAFinalityEvidenceRetention(reopenedService, path, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), false)
	require.NoError(t, err)
	read := reopened.RetainedProtectedCheckpoints(func() ([]ProtectedCheckpointClaim, error) {
		return []ProtectedCheckpointClaim{claim}, nil
	}, mar, hasher, 0, 1, uint64(len(headerRaw)+len(resultRaw)))
	got, err := read()
	require.NoError(t, err)
	require.Equal(t, root, got[0].GetRootHash())
	require.NoError(t, reopened.ReleaseProtectedCheckpoint(0, hash, consumer))
	_, err = read()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
}

func TestQualX60RetainedProtectedCheckpointsNativePinsAndLastUse(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	service := dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, service.CloseAll()) }()
	pins, err := OpenDRWAFinalityEvidenceRetention(service, t.TempDir(), qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	owner := &drwaFinalityEvidence{storage: service, retention: pins, marshaller: mar, hasher: hasher}
	const epoch = uint32(3)
	root := hasher.Compute("native selected root")
	header := &block.HeaderV3{ShardID: 0, Epoch: epoch, Nonce: 9, Round: 10, LastExecutionResult: &block.ExecutionResultInfo{}}
	headerRaw, err := mar.Marshal(header)
	require.NoError(t, err)
	hash := hasher.Compute(string(headerRaw))
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderNonce: header.Nonce, HeaderRound: header.Round, HeaderEpoch: epoch, RootHash: root,
	}}
	resultRaw, err := mar.Marshal(result)
	require.NoError(t, err)
	consumer := hasher.Compute("named native checkpoint consumer")
	derived, err := pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw, consumer)
	require.NoError(t, err)
	require.Equal(t, root, derived.Root)
	require.Equal(t, epoch, derived.Epoch)
	require.Equal(t, hash, derived.HeaderHash)
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw, consumer, consumer)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "duplicate class registration refuses")
	claim := ProtectedCheckpointClaim{HeaderHash: hash, Root: root, Epoch: epoch, Consumers: [][]byte{consumer}}
	selected := func() ([]ProtectedCheckpointClaim, error) { return []ProtectedCheckpointClaim{claim}, nil }
	budget := uint64(len(headerRaw) + len(resultRaw))
	replaced := false
	wrapper := &storageMock.ChainStorerStub{GetStorerCalled: func(dataRetriever.UnitType) (storage.Storer, error) {
		if replaced {
			return nil, storage.ErrKeyNotFound
		}
		return pins.store, nil
	}}
	startup, err := pins.NativeProtectedChildStartup(wrapper, selected, mar, hasher, 0, 4096, 32, 3, 1, budget)
	require.NoError(t, err)
	replaced = true
	_, err = startup.OpenCheckpoints(wrapper, nil)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "the shared journal storer cannot change before adapter publication")
	retained := pins.RetainedProtectedCheckpoints(selected, mar, hasher, 0, 1, budget)
	got, err := retained()
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, root, got[0].GetRootHash())
	require.True(t, got[0].GetEpoch().HasValue)
	require.Equal(t, epoch, got[0].GetEpoch().Value)
	windowHeader := &block.HeaderV3{ShardID: 0, Epoch: epoch, Nonce: 12, Round: 13,
		LastExecutionResult: &block.ExecutionResultInfo{}}
	windowRaw, err := mar.Marshal(windowHeader)
	require.NoError(t, err)
	windowHash := hasher.Compute(string(windowRaw))
	windowConsumer := hasher.Compute("ordinary native window consumer")
	require.NoError(t, owner.RetainNativeRecord(dataRetriever.BlockHeaderUnit, 0, epoch, windowHash, windowRaw, windowConsumer))
	_, err = retained()
	require.NoError(t, err, "a separate native window header without a result is not a protected checkpoint")
	require.NoError(t, owner.ReleaseNativeRecord(dataRetriever.BlockHeaderUnit, windowHash, windowConsumer))
	sharedWindow := hasher.Compute("same record native window class")
	require.NoError(t, owner.RetainNativeRecord(dataRetriever.BlockHeaderUnit, 0, epoch, hash, headerRaw, sharedWindow))
	require.NoError(t, owner.RetainNativeRecord(dataRetriever.ExecutionResultsUnit, 0, epoch, hash, resultRaw, sharedWindow))
	_, err = retained()
	require.NoError(t, err, "other native consumers of the same exact records remain independent")
	registry := owner.registryConsumer(hash)
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw, registry)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "the class-owned registry reference cannot be recast as a generic protected consumer")
	require.NoError(t, owner.RetainNativeRecord(dataRetriever.BlockHeaderUnit, 0, epoch, hash, headerRaw, registry))
	require.NoError(t, owner.RetainNativeRecord(dataRetriever.ExecutionResultsUnit, 0, epoch, hash, resultRaw, registry))
	withRegistry := claim
	withRegistry.Consumers = [][]byte{consumer, registry}
	if bytes.Compare(consumer, registry) > 0 {
		withRegistry.Consumers[0], withRegistry.Consumers[1] = withRegistry.Consumers[1], withRegistry.Consumers[0]
	}
	_, err = pins.RetainedProtectedCheckpoints(func() ([]ProtectedCheckpointClaim, error) {
		return []ProtectedCheckpointClaim{withRegistry}, nil
	}, mar, hasher, 0, 1, budget)()
	require.NoError(t, err, "the X71 registry last-use class joins the checkpoint set")
	_, err = retained()
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "the source cannot omit the live registry class")
	require.NoError(t, owner.ReleaseNativeRecord(dataRetriever.BlockHeaderUnit, hash, registry))
	_, err = retained()
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "a partial class release cannot publish a mixed pair")
	require.NoError(t, owner.ReleaseNativeRecord(dataRetriever.ExecutionResultsUnit, hash, registry))
	_, err = retained()
	require.NoError(t, err, "the X71 last-use release removes the class from both records")
	pins.mut.Lock()
	headerAt, found := pins.position(dataRetriever.BlockHeaderUnit, hash)
	if found {
		pins.entries[headerAt].Epoch++
	}
	pins.mut.Unlock()
	require.True(t, found)
	_, err = retained()
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "a retained header epoch cannot be substituted")
	pins.mut.Lock()
	pins.entries[headerAt].Epoch--
	pins.mut.Unlock()

	for name, source := range map[string]func() ([]ProtectedCheckpointClaim, error){
		"missing source": nil,
		"unavailable":    func() ([]ProtectedCheckpointClaim, error) { return nil, errors.New("unavailable") },
		"empty":          func() ([]ProtectedCheckpointClaim, error) { return nil, nil },
		"wrong root": func() ([]ProtectedCheckpointClaim, error) {
			bad := claim
			bad.Root = hasher.Compute("different root")
			return []ProtectedCheckpointClaim{bad}, nil
		},
		"wrong epoch": func() ([]ProtectedCheckpointClaim, error) {
			bad := claim
			bad.Epoch++
			return []ProtectedCheckpointClaim{bad}, nil
		},
		"wrong header": func() ([]ProtectedCheckpointClaim, error) {
			bad := claim
			bad.HeaderHash = hasher.Compute("different header")
			return []ProtectedCheckpointClaim{bad}, nil
		},
		"wrong consumer": func() ([]ProtectedCheckpointClaim, error) {
			bad := claim
			bad.Consumers = [][]byte{hasher.Compute("unregistered consumer")}
			return []ProtectedCheckpointClaim{bad}, nil
		},
		"missing consumers": func() ([]ProtectedCheckpointClaim, error) {
			bad := claim
			bad.Consumers = nil
			return []ProtectedCheckpointClaim{bad}, nil
		},
		"short root": func() ([]ProtectedCheckpointClaim, error) {
			bad := claim
			bad.Root = []byte{1}
			return []ProtectedCheckpointClaim{bad}, nil
		},
		"short consumer": func() ([]ProtectedCheckpointClaim, error) {
			bad := claim
			bad.Consumers = [][]byte{{1}}
			return []ProtectedCheckpointClaim{bad}, nil
		},
		"duplicate consumers": func() ([]ProtectedCheckpointClaim, error) {
			bad := claim
			bad.Consumers = [][]byte{consumer, consumer}
			return []ProtectedCheckpointClaim{bad}, nil
		},
		"duplicate": func() ([]ProtectedCheckpointClaim, error) { return []ProtectedCheckpointClaim{claim, claim}, nil },
	} {
		_, err = pins.RetainedProtectedCheckpoints(source, mar, hasher, 0, 2, budget*2)()
		require.ErrorIs(t, err, drwa.ErrFinalityImport, name)
	}
	tooMany := claim
	tooMany.Consumers = make([][]byte, pins.maxBytes/pins.hashBytes+1)
	_, err = pins.RetainedProtectedCheckpoints(func() ([]ProtectedCheckpointClaim, error) {
		return []ProtectedCheckpointClaim{tooMany}, nil
	}, mar, hasher, 0, 1, budget)()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	duplicateHash := claim
	duplicateHash.Root = hasher.Compute("another root claimed for the same origin")
	_, err = pins.RetainedProtectedCheckpoints(func() ([]ProtectedCheckpointClaim, error) {
		return []ProtectedCheckpointClaim{claim, duplicateHash}, nil
	}, mar, hasher, 0, 2, budget*2)()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	_, err = pins.RetainedProtectedCheckpoints(selected, mar, hasher, 0, 1, budget-1)()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	_, err = pins.RetainedProtectedCheckpoints(selected, mar, hasher, 0, 0, budget)()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	var missing *DRWAFinalityEvidenceRetention
	_, err = missing.RetainedProtectedCheckpoints(selected, mar, hasher, 0, 1, budget)()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	secondHeader := &block.HeaderV3{ShardID: 0, Epoch: epoch, Nonce: 10, Round: 11, LastExecutionResult: &block.ExecutionResultInfo{}}
	secondHeaderRaw, err := mar.Marshal(secondHeader)
	require.NoError(t, err)
	secondHash := hasher.Compute(string(secondHeaderRaw))
	secondRoot := hasher.Compute("second native root")
	secondResultRaw, err := mar.Marshal(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: secondHash, HeaderNonce: 10, HeaderRound: 11, HeaderEpoch: epoch, RootHash: secondRoot,
	}})
	require.NoError(t, err)
	secondConsumer := hasher.Compute("second checkpoint class")
	second, err := pins.RetainProtectedCheckpoint(mar, hasher, 0, secondHeaderRaw, secondResultRaw, secondConsumer)
	require.NoError(t, err)
	_, err = retained()
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "a source cannot omit another pinned local checkpoint")
	_, err = pins.RetainedProtectedCheckpoints(func() ([]ProtectedCheckpointClaim, error) {
		return []ProtectedCheckpointClaim{claim, second}, nil
	}, mar, hasher, 0, 2, budget+uint64(len(secondHeaderRaw)+len(secondResultRaw)))()
	require.NoError(t, err)
	require.NoError(t, pins.ReleaseProtectedCheckpoint(0, secondHash, secondConsumer))
	_, err = retained()
	require.NoError(t, err)
	ownerForState, err := pins.NativeProtectedChildCheckpoints(selected, mar, hasher, 0, 3, 1, budget)
	require.NoError(t, err)
	require.Nil(t, ownerForState.Locate, "pre-adapter composition installs the native locator")
	require.NotNil(t, ownerForState.Retained)
	require.Equal(t, 3, ownerForState.MaxLocators)
	_, err = pins.NativeProtectedChildCheckpoints(nil, mar, hasher, 0, 3, 1, budget)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	other := hasher.Compute("second native checkpoint consumer")
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw, other)
	require.NoError(t, err)
	_, err = retained()
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "the source cannot omit a registered native consumer")
	all := claim
	all.Consumers = [][]byte{consumer, other}
	if bytes.Compare(consumer, other) > 0 {
		all.Consumers[0], all.Consumers[1] = all.Consumers[1], all.Consumers[0]
	}
	_, err = pins.RetainedProtectedCheckpoints(func() ([]ProtectedCheckpointClaim, error) {
		return []ProtectedCheckpointClaim{all}, nil
	}, mar, hasher, 0, 1, budget)()
	require.NoError(t, err)
	require.NoError(t, pins.ReleaseProtectedCheckpoint(0, hash, other))
	_, err = retained()
	require.NoError(t, err)
	// Release one native class reference. The claim cannot survive on the
	// independently held result bytes alone.
	beforeGenericRelease, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.ErrorIs(t, owner.ReleaseNativeRecord(dataRetriever.BlockHeaderUnit, hash, consumer), drwa.ErrFinalityImport,
		"the generic native window owner cannot release a protected class")
	afterGenericRelease, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, beforeGenericRelease, afterGenericRelease)
	releasedDuringRead := false
	unstable := &marshallerMock.MarshalizerStub{
		MarshalCalled: mar.Marshal,
		UnmarshalCalled: func(obj interface{}, raw []byte) error {
			decodeErr := mar.Unmarshal(obj, raw)
			if _, result := obj.(*block.ExecutionResult); decodeErr == nil && result && !releasedDuringRead {
				releasedDuringRead = true
				require.NoError(t, pins.ReleaseProtectedCheckpoint(0, hash, consumer))
			}
			return decodeErr
		},
	}
	_, err = pins.RetainedProtectedCheckpoints(selected, unstable, hasher, 0, 1, budget)()
	require.True(t, releasedDuringRead)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "a last-use release during decode cannot return a mixed checkpoint view")
	_, err = retained()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Len(t, pins.entries, 2, "the native window still owns both exact records")
	require.NoError(t, owner.ReleaseNativeRecord(dataRetriever.BlockHeaderUnit, hash, sharedWindow))
	require.NoError(t, owner.ReleaseNativeRecord(dataRetriever.ExecutionResultsUnit, hash, sharedWindow))
	require.Empty(t, pins.entries)
	require.False(t, bytes.Equal(hash, root))
}

func TestQualX60RetainedGenesisCheckpointNativePinsAndLastUse(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	service := dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, service.CloseAll()) }()
	pins, err := OpenDRWAFinalityEvidenceRetention(service, t.TempDir(), qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	root := hasher.Compute("accepted genesis root")
	headerRaw, err := mar.Marshal(&block.Header{ShardID: 0, Epoch: 0, Nonce: 0, RootHash: root})
	require.NoError(t, err)
	first, last := hasher.Compute("genesis bootstrap"), hasher.Compute("genesis recovery")
	claim, err := pins.RetainGenesisCheckpoint(mar, hasher, 0, headerRaw, first, last)
	require.NoError(t, err)
	var absent *DRWAFinalityEvidenceRetention
	_, err = absent.RetainGenesisCheckpoint(mar, hasher, 0, headerRaw, first)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	_, err = pins.RetainGenesisCheckpoint(mar, hasher, 1, headerRaw, first)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "another shard cannot claim the local genesis")
	_, err = pins.RetainGenesisCheckpoint(mar, hasher, 0, []byte("malformed"), first)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	_, err = pins.RetainGenesisCheckpoint(mar, hasher, 0, headerRaw, []byte{1})
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.True(t, claim.Genesis)
	require.Equal(t, root, claim.Root)
	read := func() ([]ProtectedCheckpointClaim, error) { return []ProtectedCheckpointClaim{claim}, nil }
	retained := pins.RetainedProtectedCheckpoints(read, mar, hasher, 0, 1, uint64(len(headerRaw)))
	got, err := retained()
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, root, got[0].GetRootHash())
	_, err = pins.RetainGenesisCheckpoint(mar, hasher, 0, headerRaw, first, first)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	before, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	bad := claim
	bad.Root = hasher.Compute("wrong genesis root")
	_, err = pins.RetainedProtectedCheckpoints(func() ([]ProtectedCheckpointClaim, error) {
		return []ProtectedCheckpointClaim{bad}, nil
	}, mar, hasher, 0, 1, uint64(len(headerRaw)))()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.NoError(t, pins.ReleaseGenesisCheckpoint(0, claim.HeaderHash, first))
	claim.Consumers = [][]byte{last}
	_, err = retained()
	require.NoError(t, err, "the remaining class keeps the native genesis root")
	require.NoError(t, pins.ReleaseGenesisCheckpoint(0, claim.HeaderHash, last))
	require.ErrorIs(t, pins.ReleaseGenesisCheckpoint(0, claim.HeaderHash, last), drwa.ErrFinalityImport)
	_, err = retained()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	after, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.NotEqual(t, before, after)
	require.Empty(t, pins.entries)
	_, err = pins.RetainGenesisCheckpoint(mar, hasher, 0, headerRaw, first)
	require.NoError(t, err, "the exact genesis writer may start another named lifecycle")
	require.NoError(t, pins.ReleaseGenesisCheckpoint(0, claim.HeaderHash, first))
	badHeader, err := mar.Marshal(&block.Header{ShardID: 0, Epoch: 0, Nonce: 1, RootHash: root})
	require.NoError(t, err)
	_, err = pins.RetainGenesisCheckpoint(mar, hasher, 0, badHeader, first)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
}

func TestQualX60RetainedGenesisCheckpointRefusesConflictingOwnerState(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	service := dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, service.CloseAll()) }()
	pins, err := OpenDRWAFinalityEvidenceRetention(service, t.TempDir(), qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	root := hasher.Compute("genesis conflict root")
	raw, err := mar.Marshal(&block.Header{ShardID: 0, Epoch: 0, Nonce: 0, RootHash: root})
	require.NoError(t, err)
	consumer := hasher.Compute("genesis conflict consumer")
	claim, err := pins.RetainGenesisCheckpoint(mar, hasher, 0, raw, consumer)
	require.NoError(t, err)
	initial, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	refuse := func(t *testing.T, attempt func() error) {
		t.Helper()
		require.ErrorIs(t, attempt(), drwa.ErrFinalityImport)
		current, readErr := pins.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, readErr)
		require.Equal(t, initial, current, "refusal must not change durable pins")
	}
	var absent *DRWAFinalityEvidenceRetention
	refuse(t, func() error { return absent.ReleaseGenesisCheckpoint(0, claim.HeaderHash, consumer) })
	refuse(t, func() error { return pins.ReleaseGenesisCheckpoint(0, []byte{1}, consumer) })

	pins.failure = drwa.ErrFinalityImport
	refuse(t, func() error { _, e := pins.RetainGenesisCheckpoint(mar, hasher, 0, raw, consumer); return e })
	refuse(t, func() error { return pins.ReleaseGenesisCheckpoint(0, claim.HeaderHash, consumer) })
	pins.failure = nil
	originalMaxBytes := pins.maxBytes
	pins.maxBytes = 0
	refuse(t, func() error { _, e := pins.RetainGenesisCheckpoint(mar, hasher, 0, raw, consumer); return e })
	pins.maxBytes = originalMaxBytes
	refuse(t, func() error {
		return pins.retainProtectedGenesis(dataRetriever.BlockHeaderUnit, 0, claim.HeaderHash, raw, [][]byte{{1}})
	})

	refuse(t, func() error {
		return pins.retainProtectedGenesis(dataRetriever.BlockHeaderUnit, 1, claim.HeaderHash, raw, [][]byte{consumer})
	})
	pins.entries[0].ProtectedGenesis = false
	refuse(t, func() error { _, e := pins.RetainGenesisCheckpoint(mar, hasher, 0, raw, consumer); return e })
	pins.entries[0].ProtectedGenesis = true

	result := finalityEvidencePin{Unit: dataRetriever.ExecutionResultsUnit, Hash: bytes.Clone(claim.HeaderHash)}
	originalEntries := append([]finalityEvidencePin(nil), pins.entries...)
	pins.entries = append(pins.entries, result)
	sort.Slice(pins.entries, func(i, j int) bool { return finalityPinCompare(pins.entries[i], pins.entries[j]) < 0 })
	refuse(t, func() error { _, e := pins.RetainGenesisCheckpoint(mar, hasher, 0, raw, consumer); return e })
	pins.entries = originalEntries
	require.Equal(t, dataRetriever.BlockHeaderUnit, pins.entries[0].Unit)

	otherRaw, err := mar.Marshal(&block.Header{ShardID: 0, Epoch: 0, Nonce: 0, RootHash: hasher.Compute("other genesis")})
	require.NoError(t, err)
	originalMaxEntries := pins.maxEntries
	pins.maxEntries = 1
	refuse(t, func() error { _, e := pins.RetainGenesisCheckpoint(mar, hasher, 0, otherRaw, consumer); return e })
	pins.maxEntries = originalMaxEntries

	_, err = pins.RetainGenesisCheckpoint(mar, hasher, 0, raw, consumer)
	require.NoError(t, err, "a repeated exact owner receipt is idempotent")
	repeated, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, initial, repeated)
	require.NoError(t, pins.ReleaseGenesisCheckpoint(0, claim.HeaderHash, consumer))
}

func TestQualX60RetainedGenesisCheckpointMetachain(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	service := dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, service.CloseAll()) }()
	pins, err := OpenDRWAFinalityEvidenceRetention(service, t.TempDir(), qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	root := hasher.Compute("accepted metachain genesis root")
	raw, err := mar.Marshal(&block.MetaBlock{Epoch: 0, Nonce: 0, RootHash: root})
	require.NoError(t, err)
	consumer := hasher.Compute("metachain genesis class")
	claim, err := pins.RetainGenesisCheckpoint(mar, hasher, core.MetachainShardId, raw, consumer)
	require.NoError(t, err)
	nativeClaims, err := pins.NativeProtectedCheckpointClaims(mar, hasher, core.MetachainShardId)
	require.NoError(t, err)
	require.Len(t, nativeClaims, 1)
	require.Equal(t, claim, nativeClaims[0], "the native metachain genesis pin supplies its exact root")
	got, err := pins.RetainedProtectedCheckpoints(func() ([]ProtectedCheckpointClaim, error) {
		return []ProtectedCheckpointClaim{claim}, nil
	}, mar, hasher, core.MetachainShardId, 1, uint64(len(raw)))()
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, root, got[0].GetRootHash())
	_, err = pins.RetainedProtectedCheckpoints(func() ([]ProtectedCheckpointClaim, error) {
		return []ProtectedCheckpointClaim{claim}, nil
	}, mar, hasher, 0, 1, uint64(len(raw)))()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.NoError(t, pins.ReleaseGenesisCheckpoint(core.MetachainShardId, claim.HeaderHash, consumer))
	require.Empty(t, pins.entries)
}

func TestQualX60RetainedProtectedCheckpointMetaAndRefusals(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	service := dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, service.CloseAll()) }()
	pins, err := OpenDRWAFinalityEvidenceRetention(service, t.TempDir(), qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	const epoch = uint32(4)
	root := hasher.Compute("native meta checkpoint")
	header := &block.MetaBlockV3{Epoch: epoch, Nonce: 3, Round: 5, LastExecutionResult: &block.MetaExecutionResultInfo{}}
	headerRaw, err := mar.Marshal(header)
	require.NoError(t, err)
	hash := hasher.Compute(string(headerRaw))
	result := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: 3, HeaderRound: 5, HeaderEpoch: epoch, RootHash: root},
	}}
	resultRaw, err := mar.Marshal(result)
	require.NoError(t, err)
	first, last := hasher.Compute("first class"), hasher.Compute("last class")
	claim, err := pins.RetainProtectedCheckpoint(mar, hasher, core.MetachainShardId, headerRaw, resultRaw, first, last)
	require.NoError(t, err)
	nativeClaims, err := pins.NativeProtectedCheckpointClaims(mar, hasher, core.MetachainShardId)
	require.NoError(t, err)
	require.Len(t, nativeClaims, 1)
	require.Equal(t, claim, nativeClaims[0], "the paired native meta result supplies the checkpoint root")
	require.Equal(t, root, claim.Root)
	require.Equal(t, hash, claim.HeaderHash)
	require.Len(t, claim.Consumers, 2)
	read := func() ([]ProtectedCheckpointClaim, error) { return []ProtectedCheckpointClaim{claim}, nil }
	retained := pins.RetainedProtectedCheckpoints(read, mar, hasher, core.MetachainShardId, 1, 1024)
	got, err := retained()
	require.NoError(t, err)
	require.Equal(t, root, got[0].GetRootHash())
	_, err = pins.RetainedProtectedCheckpoints(read, mar, hasher, 0, 1, 1024)()
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "local shard selection is not interchangeable")
	require.ErrorIs(t, pins.ReleaseProtectedCheckpoint(0, hash, first), drwa.ErrFinalityImport)
	require.ErrorIs(t, pins.ReleaseProtectedCheckpoint(core.MetachainShardId, hash, hasher.Compute("absent")), drwa.ErrFinalityImport)
	badResult := append([]byte(nil), resultRaw...)
	badResult[len(badResult)-1] ^= 1
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, core.MetachainShardId, headerRaw, badResult, first)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "the native result cannot change beneath the header")
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, core.MetachainShardId, []byte("invalid"), resultRaw, first)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, core.MetachainShardId, headerRaw, nil, first)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	var missing *DRWAFinalityEvidenceRetention
	_, err = missing.RetainProtectedCheckpoint(mar, hasher, core.MetachainShardId, headerRaw, resultRaw, first)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.ErrorIs(t, missing.ReleaseProtectedCheckpoint(core.MetachainShardId, hash, first), drwa.ErrFinalityImport)

	// Corrupt an in-memory retained record as a hostile persisted readback.
	pins.mut.Lock()
	at, found := pins.position(dataRetriever.ExecutionResultsUnit, hash)
	if found {
		pins.entries[at].Record = badResult
	}
	pins.mut.Unlock()
	require.True(t, found)
	_, err = retained()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	pins.mut.Lock()
	pins.entries[at].Record = resultRaw
	pins.mut.Unlock()
	_, err = retained()
	require.NoError(t, err)
	require.NoError(t, pins.ReleaseProtectedCheckpoint(core.MetachainShardId, hash, first))
	claim.Consumers = [][]byte{last}
	_, err = retained()
	require.NoError(t, err, "the remaining class retains the exact checkpoint")
	require.NoError(t, pins.ReleaseProtectedCheckpoint(core.MetachainShardId, hash, last))
	_, err = retained()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
}

func TestQualX60RetainedProtectedCheckpointAtomicRefusals(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	service := dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, service.CloseAll()) }()
	pins, err := OpenDRWAFinalityEvidenceRetention(service, t.TempDir(), qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	const epoch = uint32(2)
	root := hasher.Compute("atomic native root")
	header := &block.HeaderV3{ShardID: 0, Epoch: epoch, Nonce: 4, Round: 6, LastExecutionResult: &block.ExecutionResultInfo{}}
	headerRaw, err := mar.Marshal(header)
	require.NoError(t, err)
	hash := hasher.Compute(string(headerRaw))
	resultRaw, err := mar.Marshal(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderNonce: 4, HeaderRound: 6, HeaderEpoch: epoch, RootHash: root,
	}})
	require.NoError(t, err)
	consumer := hasher.Compute("atomic class")
	claim, err := pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw, consumer)
	require.NoError(t, err)
	before, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw, consumer)
	require.NoError(t, err, "repeating an identical class registration is idempotent")
	after, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, before, after)
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw, []byte{1})
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.ErrorIs(t, pins.ReleaseProtectedCheckpoint(0, hash, []byte{1}), drwa.ErrFinalityImport)
	require.ErrorIs(t, pins.retainProtectedPair(dataRetriever.BlockHeaderUnit, epoch, []byte{1}, headerRaw, resultRaw, [][]byte{consumer}), drwa.ErrFinalityImport)

	headerAt, found := pins.position(dataRetriever.BlockHeaderUnit, hash)
	require.True(t, found)
	pins.mut.Lock()
	pins.entries[headerAt].Epoch++
	pins.mut.Unlock()
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw, consumer)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.ErrorIs(t, pins.ReleaseProtectedCheckpoint(0, hash, consumer), drwa.ErrFinalityImport)
	pins.mut.Lock()
	pins.entries[headerAt].Epoch--
	pins.mut.Unlock()

	fault := errors.New("durable retention write uncertain")
	pins.mut.Lock()
	pins.failure = fault
	pins.mut.Unlock()
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw, consumer)
	require.ErrorIs(t, err, fault)
	require.ErrorIs(t, pins.ReleaseProtectedCheckpoint(0, hash, consumer), fault)
	pins.mut.Lock()
	pins.failure = nil
	pins.mut.Unlock()

	second := hasher.Compute("other class")
	pins.mut.Lock()
	pins.entries[headerAt].Registration = []drwa.RegistrationAckReferenceSnapshot{{Consumer: second}}
	pins.mut.Unlock()
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw, second)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "a registration-owned reference is not a checkpoint class")
	pins.mut.Lock()
	pins.entries[headerAt].Registration = nil
	pins.mut.Unlock()
	_, err = pins.NativeProtectedChildCheckpoints(func() ([]ProtectedCheckpointClaim, error) {
		return nil, errors.New("authentic source unavailable")
	}, mar, hasher, 0, 1, 1, 2048)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)

	secondHeader := &block.HeaderV3{ShardID: 0, Epoch: epoch, Nonce: 5, Round: 7, LastExecutionResult: &block.ExecutionResultInfo{}}
	secondHeaderRaw, err := mar.Marshal(secondHeader)
	require.NoError(t, err)
	secondHash := hasher.Compute(string(secondHeaderRaw))
	secondResultRaw, err := mar.Marshal(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: secondHash, HeaderNonce: 5, HeaderRound: 7, HeaderEpoch: epoch, RootHash: hasher.Compute("next root"),
	}})
	require.NoError(t, err)
	pins.maxEntries = len(pins.entries)
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, 0, secondHeaderRaw, secondResultRaw, second)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "bounded retention cannot partially pin a pair")
	pins.maxEntries = 8
	got, err := pins.RetainedProtectedCheckpoints(func() ([]ProtectedCheckpointClaim, error) {
		return []ProtectedCheckpointClaim{claim}, nil
	}, mar, hasher, 0, 1, 2048)()
	require.NoError(t, err)
	require.Equal(t, root, got[0].GetRootHash())
	// A malformed persisted pin can carry metadata from one epoch and a
	// different epoch in the exact native header bytes. The retained reader
	// must compare both rather than trusting either copy alone.
	hostileHeader := &block.HeaderV3{ShardID: 0, Epoch: epoch + 1, Nonce: 8, Round: 9, LastExecutionResult: &block.ExecutionResultInfo{}}
	hostileHeaderRaw, err := mar.Marshal(hostileHeader)
	require.NoError(t, err)
	hostileHash := hasher.Compute(string(hostileHeaderRaw))
	hostileResultRaw, err := mar.Marshal(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hostileHash, HeaderNonce: 8, HeaderRound: 9, HeaderEpoch: epoch, RootHash: root,
	}})
	require.NoError(t, err)
	require.NoError(t, pins.retainProtectedPair(dataRetriever.BlockHeaderUnit, epoch, hostileHash,
		hostileHeaderRaw, hostileResultRaw, [][]byte{second}))
	_, err = pins.RetainedProtectedCheckpoints(func() ([]ProtectedCheckpointClaim, error) {
		return []ProtectedCheckpointClaim{{HeaderHash: hostileHash, Root: root, Epoch: epoch, Consumers: [][]byte{second}}}, nil
	}, mar, hasher, 0, 1, 2048)()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.NoError(t, pins.ReleaseProtectedCheckpoint(0, hostileHash, second))
}
