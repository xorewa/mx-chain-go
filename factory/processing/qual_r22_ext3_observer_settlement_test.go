package processing

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type qualObserverSettlementWake struct {
	*drwa.RegistrationAckWitnessService
	calls int
}

func (w *qualObserverSettlementWake) NotifyNativeRegistrationSettlement() {
	w.RegistrationAckWitnessService.NotifyNativeRegistrationSettlement()
	w.calls++
}

// Offline replay of the delivered carrier, writer result and pre-refusal WAL.
// The authentic bytes stay in the private read-only delivery and scratch.
func TestQualR22EXT3DeliveredObserverSettlement(t *testing.T) {
	t.Run("team_delivery", func(t *testing.T) {
		r22ReplayObserverSettlement(t, r22ObserverReplay{
			sourceEnv: "DRWA_EXT3_REPLAY_DIR", carrier: 441, selected: 439,
			walSequence: 14, journalBytes: 8012,
		})
	})
	t.Run("x17_baseline", func(t *testing.T) {
		r22ReplayObserverSettlement(t, r22ObserverReplay{
			sourceEnv: "DRWA_EXT3_X17_REPLAY_DIR", carrier: 89, selected: 88,
			walSequence: 15, journalBytes: 8092, priorAnchor: 87,
		})
	})
}

type r22ObserverReplay struct {
	sourceEnv                                   string
	carrier, selected, walSequence, priorAnchor uint64
	journalBytes                                int
}

func r22ReplayObserverSettlement(t *testing.T, fixture r22ObserverReplay) {
	t.Helper()
	replay := os.Getenv(fixture.sourceEnv)
	if replay == "" {
		t.Skip("private observer3 replay data not mounted")
	}
	read := func(template string, n uint64) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(replay, fmt.Sprintf(template, n)))
		require.NoError(t, err)
		return raw
	}
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	carrierRaw := read("carrier-%d.bin", fixture.carrier)
	carrier, err := process.UnmarshalMetaHeaderV3(codec, carrierRaw)
	require.NoError(t, err)
	child, err := process.UnmarshalMetaHeaderV3(codec, read("carrier-%d.bin", fixture.carrier+1))
	require.NoError(t, err)
	require.Equal(t, hasher.Compute(string(carrierRaw)), child.GetPrevHash())
	require.Equal(t, carrier.GetNonce()+1, child.GetNonce())
	selected := carrier.(*block.MetaBlockV3).GetLastExecutionResult().GetExecutionResult()
	require.Equal(t, fixture.selected, selected.GetHeaderNonce())
	hdrRaw, resultRaw := read("header-%d.bin", fixture.carrier), read("result-%d.bin", fixture.carrier)
	hdr, err := process.UnmarshalMetaHeaderV3(codec, hdrRaw)
	require.NoError(t, err)
	require.Equal(t, selected.GetHeaderHash(), hasher.Compute(string(hdrRaw)))
	require.Equal(t, selected.GetHeaderEpoch(), hdr.GetEpoch())
	require.Equal(t, selected.GetHeaderRound(), hdr.GetRound())
	require.Equal(t, selected.GetHeaderNonce(), hdr.GetNonce())
	result, err := process.UnmarshallMetaExecutionResult(codec, resultRaw)
	require.NoError(t, err)
	require.Equal(t, selected.GetRootHash(), result.GetRootHash())
	require.Equal(t, selected.GetHeaderHash(), result.GetHeaderHash())
	require.Equal(t, selected.GetHeaderEpoch(), result.GetHeaderEpoch())
	require.Equal(t, selected.GetHeaderRound(), result.GetHeaderRound())
	require.Equal(t, selected.GetHeaderNonce(), result.GetHeaderNonce())

	dir := filepath.Join(t.TempDir(), "observer3", "db", "storage")
	require.NoError(t, os.MkdirAll(dir, 0700))
	const ackBytes = 8192
	dbConfig := config.DBConfig{BatchDelaySeconds: 1, MaxBatchSize: 1, MaxOpenFiles: 1}
	limits := config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: ackBytes}
	seed := dataRetriever.NewChainStorer()
	initial, err := openDRWAFinalityEvidenceRetention(seed, dir, dbConfig, hasher.Size(), limits, true)
	require.NoError(t, err)
	original := read("journal-%04d.json", fixture.walSequence)
	require.Len(t, original, fixture.journalBytes)
	var retained []finalityEvidencePin
	require.NoError(t, json.Unmarshal(original, &retained))
	require.Len(t, retained, 13)
	require.NoError(t, initial.store.Put([]byte(finalityRetentionKey), original))
	require.NoError(t, seed.CloseAll())
	accounts := integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	startRoot, err := accounts.RootHash()
	require.NoError(t, err)
	startJournal := accounts.JournalLen()
	current := selected
	info := holders.NewBlockInfo(current.GetHeaderHash(), current.GetHeaderNonce(), current.GetRootHash())
	assertState := func() {
		root, rootErr := accounts.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, startRoot, root)
		require.Equal(t, startJournal, accounts.JournalLen())
	}

	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SupernovaFlag)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
		return flag == common.SupernovaFlag && epoch >= selected.GetHeaderEpoch()
	}
	open := func() (*dataRetriever.ChainStorer, *drwaFinalityEvidence) {
		service := dataRetriever.NewChainStorer()
		retention, openErr := openDRWAFinalityEvidenceRetention(service, dir, dbConfig, hasher.Size(), limits, false)
		require.NoError(t, openErr)
		source := &drwaFinalityEvidence{storage: service, retention: retention, marshaller: codec, hasher: hasher,
			headers: &pool.HeadersPoolStub{GetHeaderByHashCalled: func([]byte) (data.HeaderHandler, error) {
				return nil, storage.ErrKeyNotFound
			}},
			windowValidity: 596000, windowTimeFlags: flags,
			nativeHistorySelection: config.DRWANativeHistoryLimits{Bytes: 8 << 20, Entries: 32768}}
		require.Equal(t, ackBytes, retention.maxBytes)
		return service, source
	}
	service, source := open()
	for unit, raw := range map[dataRetriever.UnitType][]byte{dataRetriever.MetaBlockUnit: hdrRaw, dataRetriever.ExecutionResultsUnit: resultRaw} {
		writer, _ := qualEvidenceNativeStorer(t, dir, unit, hdr.GetEpoch())
		service.AddStorer(unit, writer)
		require.NoError(t, writer.PutInEpoch(selected.GetHeaderHash(), raw, hdr.GetEpoch()))
		writer.ClearCache()
	}
	bind := func(source *drwaFinalityEvidence) (*drwaMetaFinalityImport, *qualObserverSettlementWake) {
		witness := qualR22NativeRegistrationWitness(t, source, accounts, func() common.BlockInfo { return info },
			func(epoch uint32, round uint64) error {
				if epoch != current.GetHeaderEpoch() || round != current.GetHeaderRound() {
					return drwa.ErrRegistrationAckUnavailable
				}
				return nil
			}, dir)
		require.NoError(t, witness.BindNativeRegistrationRetention(1000))
		wake := &qualObserverSettlementWake{RegistrationAckWitnessService: witness}
		return &drwaMetaFinalityImport{ackWitness: wake}, wake
	}
	snapshot := func() []byte {
		raw, getErr := source.retention.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, getErr)
		return raw
	}
	assertAnchor := func(nonce uint64) {
		t.Helper()
		var pins []finalityEvidencePin
		require.NoError(t, json.Unmarshal(snapshot(), &pins))
		if nonce == 0 {
			require.JSONEq(t, "[]", string(snapshot()))
			return
		}
		require.Len(t, pins, 2)
		require.Equal(t, dataRetriever.MetaBlockUnit, pins[0].Unit)
		require.Equal(t, dataRetriever.ExecutionResultsUnit, pins[1].Unit)
		for _, pin := range pins {
			require.NotNil(t, pin.Anchor)
			require.Equal(t, nonce, pin.Anchor.Nonce)
			var previous *finalityEvidencePin
			for i := range retained {
				if retained[i].Unit == pin.Unit && retained[i].Anchor != nil && retained[i].Anchor.Nonce == nonce {
					previous = &retained[i]
					break
				}
			}
			if previous != nil {
				require.Equal(t, previous.Anchor, pin.Anchor)
				require.Equal(t, previous.Record, pin.Record)
				require.Empty(t, pin.Consumers)
			}
		}
	}
	hook, wake := bind(source)
	refs, err := source.retention.registrationAckReferences()
	require.NoError(t, err)
	require.Empty(t, refs)
	require.Equal(t, drwa.ErrFinalityImport, hook.ReconcileDRWARegistrationAckRetention())
	require.Zero(t, wake.calls)
	require.Equal(t, original, snapshot())
	assertState()
	t.Logf("legacy settlement: exact refusal with %d-byte pre-call ACK journal and zero notifications", len(original))

	// The recovered journal proves the incident, but only contains surviving
	// window pins. Refuse its cutover before notifying or moving those bytes.
	startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir, Persisted: true}
	require.Equal(t, errNativeWindowContinuity, source.installNativeWindow(startup, dbConfig.MaxOpenFiles))
	require.Nil(t, source.windowStore)
	require.Equal(t, original, snapshot())
	_, err = source.retention.store.Get(nativeWindowCutoverKey)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.NoDirExists(t, filepath.Join(dir, nativeWindowDirectory))
	require.Zero(t, wake.calls)
	assertState()
	require.NoError(t, service.CloseAll())

	// The same exact header cannot bypass the small-store limit. The initial
	// ACK frame stays empty, and no truncated record becomes readable.
	tinySource, tiny := qualR22WindowInstallCoverage(t, 4096)
	tinySource.windowTimeFlags = flags
	tinySource.nativeHistorySelection = config.DRWANativeHistoryLimits{Bytes: 99, Entries: 1}
	require.NoError(t, tinySource.installNativeWindow(tiny, dbConfig.MaxOpenFiles))
	err = tinySource.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, hdr, selected.GetHeaderHash(), hdrRaw, nil, nil)
	// Lane I2 I1: the site's vm creator; node-local with the cause kept.
	require.ErrorIs(t, err, errNativeWindowCapacity)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	raw, err := tinySource.readRetained(dataRetriever.MetaBlockUnit, hdr.GetEpoch(), selected.GetHeaderHash())
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Nil(t, raw)
	tinyACK, err := tinySource.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.JSONEq(t, "[]", string(tinyACK))

	// Replay the same delivered writer bytes through a fresh native window.
	// This exercises the prospective owner without asserting that the lost
	// legacy window could be reconstructed from surviving pins.
	dir = filepath.Join(t.TempDir(), "observer3", "db", "storage")
	require.NoError(t, os.MkdirAll(dir, 0700))
	fresh := dataRetriever.NewChainStorer()
	_, err = openDRWAFinalityEvidenceRetention(fresh, dir, dbConfig, hasher.Size(), limits, true)
	require.NoError(t, err)
	require.NoError(t, fresh.CloseAll())
	service, source = open()
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
	startup.OriginalDatabasePath, startup.Persisted = dir, false
	require.NoError(t, source.installNativeWindow(startup, dbConfig.MaxOpenFiles))
	headers := make(map[string]data.HeaderHandler)
	for _, pin := range retained {
		if pin.Unit != dataRetriever.MetaBlockUnit && pin.Unit != dataRetriever.BlockHeaderUnit {
			continue
		}
		shard := uint32(0)
		if pin.Unit == dataRetriever.MetaBlockUnit {
			shard = core.MetachainShardId
		}
		header, readErr := process.UnmarshalHeader(shard, codec, pin.Record)
		require.NoError(t, readErr)
		headers[string(pin.Hash)] = header
	}
	var priorAnchor *drwa.RegistrationAckAnchorSnapshot
	var priorRecords []drwa.RegistrationAckRecordSnapshot
	for _, pin := range retained {
		if finalityContainsConsumer(pin.Consumers, source.windowConsumer(pin.Hash)) {
			header := headers[string(pin.Hash)]
			require.NotNil(t, header)
			require.Equal(t, pin.Epoch, header.GetEpoch())
			require.NoError(t, source.PinNativeWindowRecord(pin.Unit, header, pin.Hash, pin.Record, nil, nil))
		}
		if pin.Anchor != nil {
			priorAnchor = pin.Anchor
			priorRecords = append(priorRecords, drwa.RegistrationAckRecordSnapshot{
				Unit: pin.Unit, Shard: core.MetachainShardId, Epoch: pin.Epoch, Hash: pin.Hash, Record: pin.Record,
			})
		}
	}
	if priorAnchor != nil {
		require.NoError(t, source.retainRegistrationAnchorRecords(*priorAnchor, priorRecords))
	}
	for unit, raw := range map[dataRetriever.UnitType][]byte{dataRetriever.MetaBlockUnit: hdrRaw, dataRetriever.ExecutionResultsUnit: resultRaw} {
		writer, _ := qualEvidenceNativeStorer(t, dir, unit, hdr.GetEpoch())
		service.AddStorer(unit, writer)
		require.NoError(t, writer.PutInEpoch(selected.GetHeaderHash(), raw, hdr.GetEpoch()))
		writer.ClearCache()
	}
	hook, wake = bind(source)
	assertAnchor(fixture.priorAnchor)
	require.NoError(t, hook.ReconcileDRWARegistrationAckRetention())
	require.Equal(t, 1, wake.calls)
	require.Less(t, len(snapshot()), ackBytes)
	assertAnchor(fixture.selected)
	anchor := snapshot()
	for _, pin := range retained {
		got, gotErr := source.readRetained(pin.Unit, pin.Epoch, pin.Hash)
		require.NoError(t, gotErr)
		require.Equal(t, pin.Record, got)
	}
	assertState()
	require.NoError(t, service.CloseAll())

	service, source = open()
	startup.Persisted = true
	selectedCapacity := source.nativeHistorySelection
	source.nativeHistorySelection.Entries++
	require.ErrorIs(t, source.installNativeWindow(startup, dbConfig.MaxOpenFiles), drwa.ErrFinalityImport)
	source.nativeHistorySelection = config.DRWANativeHistoryLimits{}
	require.ErrorIs(t, source.installNativeWindow(startup, dbConfig.MaxOpenFiles), drwa.ErrFinalityImport)
	source.nativeHistorySelection = selectedCapacity
	require.Equal(t, anchor, snapshot())
	require.NoError(t, source.installNativeWindow(startup, dbConfig.MaxOpenFiles))
	hook, wake = bind(source)
	require.NoError(t, hook.ReconcileDRWARegistrationAckRetention())
	require.Equal(t, 1, wake.calls)
	require.Equal(t, anchor, snapshot())
	for _, pin := range retained {
		got, gotErr := source.readRetained(pin.Unit, pin.Epoch, pin.Hash)
		require.NoError(t, gotErr)
		require.Equal(t, pin.Record, got)
	}
	// The next delivered carrier selects a different V3 result. Its third
	// header proves it was the later settled carrier in this replay.
	grandchild, err := process.UnmarshalMetaHeaderV3(codec, read("carrier-%d.bin", fixture.carrier+2))
	require.NoError(t, err)
	require.Equal(t, hasher.Compute(string(read("carrier-%d.bin", fixture.carrier+1))), grandchild.GetPrevHash())
	require.Equal(t, child.GetNonce()+1, grandchild.GetNonce())
	current = child.(*block.MetaBlockV3).GetLastExecutionResult().GetExecutionResult()
	require.Greater(t, current.GetHeaderNonce(), selected.GetHeaderNonce())
	nextRaw, nextResult := read("header-%d.bin", fixture.carrier+1), read("result-%d.bin", fixture.carrier+1)
	next, err := process.UnmarshalMetaHeaderV3(codec, nextRaw)
	require.NoError(t, err)
	require.Equal(t, current.GetHeaderHash(), hasher.Compute(string(nextRaw)))
	nextWriter, err := process.UnmarshallMetaExecutionResult(codec, nextResult)
	require.NoError(t, err)
	require.Equal(t, current.GetRootHash(), nextWriter.GetRootHash())
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, next, current.GetHeaderHash(), nextRaw, nil, nil))
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.ExecutionResultsUnit, next, current.GetHeaderHash(), nextResult, nil, nil))
	info = holders.NewBlockInfo(current.GetHeaderHash(), current.GetHeaderNonce(), current.GetRootHash())
	require.NoError(t, hook.ReconcileDRWARegistrationAckRetention())
	require.Equal(t, 2, wake.calls)
	assertAnchor(current.GetHeaderNonce())
	require.NotEqual(t, anchor, snapshot())
	require.Less(t, len(snapshot()), ackBytes)
	raw, err = source.retention.read(dataRetriever.ExecutionResultsUnit, next.GetEpoch(), current.GetHeaderHash())
	require.NoError(t, err)
	require.Equal(t, nextResult, raw)
	_, err = source.retention.read(dataRetriever.ExecutionResultsUnit, hdr.GetEpoch(), selected.GetHeaderHash())
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	raw, err = source.readRetained(dataRetriever.ExecutionResultsUnit, hdr.GetEpoch(), selected.GetHeaderHash())
	oldInWindow := false
	for _, pin := range retained {
		if pin.Unit == dataRetriever.ExecutionResultsUnit && bytes.Equal(pin.Hash, selected.GetHeaderHash()) {
			oldInWindow = finalityContainsConsumer(pin.Consumers, source.windowConsumer(pin.Hash))
			break
		}
	}
	if oldInWindow {
		require.NoError(t, err)
		require.Equal(t, resultRaw, raw)
	} else {
		// X17's old journal had the selected header and proof but no result
		// window pin. The temporary ACK anchor did not create a new claim.
		require.Equal(t, storage.ErrKeyNotFound, err)
		require.Nil(t, raw)
	}
	assertState()

	// A crash image of the running node (its synchronously written files
	// while the owner is open) is the committed window. Cold reopen admits
	// it without a resync and reaches the native settlement notification.
	// A clean close of the running node reopens the same way.
	image := filepath.Join(t.TempDir(), "observer3", "db", "storage")
	claudeCopyTree(t, dir, image)
	latest, running, live := snapshot(), service, dir
	reopenAt := func(root string) {
		t.Helper()
		dir = root
		startup.OriginalDatabasePath = root
		service, source = open()
		require.NoError(t, source.installNativeWindow(startup, dbConfig.MaxOpenFiles))
		hook, wake = bind(source)
		require.NoError(t, hook.ReconcileDRWARegistrationAckRetention())
		require.Equal(t, 1, wake.calls)
		require.Equal(t, latest, snapshot())
		got, gotErr := source.readRetained(dataRetriever.ExecutionResultsUnit, next.GetEpoch(), current.GetHeaderHash())
		require.NoError(t, gotErr)
		require.Equal(t, nextResult, got)
		assertState()
	}
	reopenAt(image)
	require.NoError(t, service.CloseAll())
	require.NoError(t, running.CloseAll())
	reopenAt(live)
	t.Logf("separate history: replayed %d retained records; cold settlement and replacement reached the bound native witness", len(retained))
}
