package processing

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

// EXT-6 sweep (sites 1, 2, 3, 5): with the separate native history
// installed, the retention journal's pins (metadata and exact native
// record) are kept in that history, one key per pin and partition, instead
// of in the 8 KiB journal frame. Registration ACK holds have their own
// partition; the window and the shared pins keep the selected budget.
//
// The ACK bound values below are explicit TEST values; the production bound
// is the admitted NativeHistory.AckBytes/AckEntries selection (R2 pending).
const (
	ext6TestAckBytes   = 1 << 20
	ext6TestAckEntries = 1024
)

type ext6Node struct {
	t       *testing.T
	dir     string
	chain   *dataRetriever.ChainStorer
	e       *drwaFinalityEvidence
	sel     config.DRWANativeHistoryLimits
	status  *statusHandler.AppStatusHandlerStub
	counted map[string]int
}

func ext6Selection(ackBytes, ackEntries int) config.DRWANativeHistoryLimits {
	return config.DRWANativeHistoryLimits{Bytes: 8388608, Entries: 32768, AckBytes: ackBytes, AckEntries: ackEntries}
}

func ext6Open(t *testing.T, dir string, fresh bool, sel config.DRWANativeHistoryLimits) (*ext6Node, error) {
	t.Helper()
	chain := dataRetriever.NewChainStorer()
	hasher := blake2b.NewBlake2b()
	p, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, fresh)
	require.NoError(t, err)
	n := &ext6Node{t: t, dir: dir, chain: chain, sel: sel, counted: make(map[string]int)}
	n.status = &statusHandler.AppStatusHandlerStub{
		IncrementHandler:      func(key string) { n.counted[key]++ },
		SetStringValueHandler: func(key string, value string) { n.counted[key+"="+value]++ },
	}
	n.e = &drwaFinalityEvidence{storage: chain, retention: p, hasher: hasher, marshaller: &marshal.GogoProtoMarshalizer{},
		windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags(), nativeHistorySelection: sel, statusHandler: n.status,
		history: &nativeAcceptedHistory{shard: core.MetachainShardId}, stopNode: func(string) { n.counted["stop"]++ }}
	startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir, Persisted: !fresh}
	if err = n.e.installNativeWindow(startup, qualEvidenceDBConfig().MaxOpenFiles); err != nil {
		require.NoError(t, chain.CloseAll())
		return nil, err
	}
	t.Cleanup(func() { _ = chain.CloseAll() })
	return n, nil
}

func (n *ext6Node) reopen() (*ext6Node, error) {
	require.NoError(n.t, n.chain.CloseAll())
	return ext6Open(n.t, n.dir, false, n.sel)
}

func (n *ext6Node) frame() []byte {
	raw, err := n.e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(n.t, err)
	return raw
}

func ext6Leg(name string) drwa.RegistrationAckReferenceSnapshot {
	h := blake2b.NewBlake2b()
	return drwa.RegistrationAckReferenceSnapshot{Consumer: h.Compute("ext6 leg " + name), Token: []byte("EXT6-" + name),
		Effect: h.Compute("ext6 effect " + name), Outcome: h.Compute("ext6 outcome " + name)}
}

// ext6Nodes are native content-addressed trie-node-shaped records.
func ext6Nodes(seed string, count, size int) []drwa.RegistrationAckRecordSnapshot {
	h := blake2b.NewBlake2b()
	out := make([]drwa.RegistrationAckRecordSnapshot, 0, count)
	for i := 0; i < count; i++ {
		raw := bytes.Repeat([]byte(seed+string(rune('a'+i))), size/(len(seed)+1)+1)[:size]
		out = append(out, drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.UserAccountsUnit, Epoch: 7, Hash: h.Compute(string(raw)), Record: raw})
	}
	return out
}

func ext6LargeMetaRecord(t *testing.T) drwa.RegistrationAckRecordSnapshot {
	raw, hash, h := qualExt6LargeMeta(t)
	return drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.MetaBlockUnit, Hash: hash, Shard: core.MetachainShardId, Epoch: h.epoch, Record: raw}
}

func ext6SourceRecords(t *testing.T, e *drwaFinalityEvidence, ref drwa.RegistrationAckReferenceSnapshot) map[string][]byte {
	t.Helper()
	records, err := e.RegistrationAckSourceRecords(ref)
	require.NoError(t, err)
	out := make(map[string][]byte, len(records))
	for _, r := range records {
		out[string(r.Hash)] = r.Record
	}
	return out
}

// Site 1: the exact 11783-byte native metablock and a set of moderate native
// records together exceed the 8 KiB frame; both are held, survive restart,
// and the frame stays empty.
func TestQualClaudeExt6AckHoldKeepsLargeAndManyNativeRecords(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	large := ext6LargeMetaRecord(t)
	legA, legB := ext6Leg("a"), ext6Leg("b")
	require.NoError(t, n.e.retention.retainRegistrationAck(legA, []drwa.RegistrationAckRecordSnapshot{large}))
	moderate := ext6Nodes("moderate", 8, 1800)
	require.NoError(t, n.e.retention.retainRegistrationAck(legB, moderate))
	require.Equal(t, []byte("[]"), n.frame(), "with the separate history the 8 KiB frame holds no pin")
	require.Greater(t, n.e.windowStore.ackBytes, 8192+len(large.Record))
	require.Zero(t, n.e.windowStore.usedBytes, "ACK holds never consume the shared partition")

	n, err = n.reopen()
	require.NoError(t, err)
	got := ext6SourceRecords(t, n.e, legA)
	require.Equal(t, large.Record, got[string(large.Hash)])
	got = ext6SourceRecords(t, n.e, legB)
	require.Len(t, got, len(moderate))
	for _, r := range moderate {
		require.Equal(t, r.Record, got[string(r.Hash)])
	}
	refs, err := n.e.RegistrationAckReferences()
	require.NoError(t, err)
	require.Len(t, refs, 2)
}

// The legacy layout (no separate history) keeps its 8 KiB frame unchanged:
// the same holds are refused there exactly as before.
func TestQualClaudeExt6LegacyFrameUnchanged(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	pins, err := openDRWAFinalityEvidenceRetention(dataRetriever.NewChainStorer(), t.TempDir(), qualEvidenceDBConfig(), hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, true)
	require.NoError(t, err)
	require.ErrorIs(t, pins.retainRegistrationAck(ext6Leg("a"), []drwa.RegistrationAckRecordSnapshot{ext6LargeMetaRecord(t)}), drwa.ErrFinalityImport)
	err = pins.retainRegistrationAck(ext6Leg("b"), ext6Nodes("moderate", 8, 1800))
	require.Equal(t, drwa.ErrFinalityImport, err, "a full legacy frame keeps its existing error")
}

// Site 1 through the factory owner (writer verification uses the history's
// bound): the selected source record is admitted and readable.
func TestQualClaudeExt6RetainRegistrationAckOwnerBound(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	large := ext6LargeMetaRecord(t)
	leg := ext6Leg("owner")
	require.NoError(t, n.e.RetainRegistrationAck(x52RetentionSelection(t, leg, []drwa.RegistrationAckRecordSnapshot{large})))
	require.Equal(t, large.Record, ext6SourceRecords(t, n.e, leg)[string(large.Hash)])
}

// Site 2: the ACK anchor is the exact native metablock and its result.
func TestQualClaudeExt6AnchorKeepsLargeNativeMetablockAcrossRestart(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	raw, hash, h := qualExt6LargeMeta(t)
	mar := &marshal.GogoProtoMarshalizer{}
	ref := drwa.RegistrationAckAnchorSnapshot{Nonce: h.nonce, Hash: hash, Root: blake2b.NewBlake2b().Compute("ext6 anchor root")}
	resultRaw, err := mar.Marshal(&block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderNonce: h.nonce, HeaderEpoch: h.epoch, HeaderRound: h.round, RootHash: ref.Root}}})
	require.NoError(t, err)
	records := []drwa.RegistrationAckRecordSnapshot{
		{Unit: dataRetriever.MetaBlockUnit, Hash: hash, Shard: core.MetachainShardId, Epoch: h.epoch, Record: raw},
		{Unit: dataRetriever.ExecutionResultsUnit, Hash: hash, Shard: core.MetachainShardId, Epoch: h.epoch, Record: resultRaw},
	}
	require.NoError(t, n.e.retainRegistrationAnchorRecords(ref, records))
	require.Equal(t, []byte("[]"), n.frame())

	n, err = n.reopen()
	require.NoError(t, err)
	got, err := n.e.retention.read(dataRetriever.MetaBlockUnit, 0, hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	got, err = n.e.RegistrationAckExecutionResult(hash, h.epoch)
	require.NoError(t, err)
	require.Equal(t, resultRaw, got)
	// A later tuple replaces the anchor; the old records leave the history.
	before := n.e.windowStore.ackBytes
	small := claudeExt4Meta(t, h.nonce+1)
	smallResult, err := mar.Marshal(&block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: small.hash, HeaderNonce: h.nonce + 1, HeaderEpoch: 7, HeaderRound: h.nonce + 2, RootHash: ref.Root}}})
	require.NoError(t, err)
	next := drwa.RegistrationAckAnchorSnapshot{Nonce: h.nonce + 1, Hash: small.hash, Root: ref.Root}
	require.NoError(t, n.e.retainRegistrationAnchorRecords(next, []drwa.RegistrationAckRecordSnapshot{
		{Unit: dataRetriever.MetaBlockUnit, Hash: small.hash, Shard: core.MetachainShardId, Epoch: 7, Record: small.raw},
		{Unit: dataRetriever.ExecutionResultsUnit, Hash: small.hash, Shard: core.MetachainShardId, Epoch: 7, Record: smallResult},
	}))
	require.Less(t, n.e.windowStore.ackBytes, before)
	_, err = n.e.retention.read(dataRetriever.MetaBlockUnit, 0, hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
}

// Site 5: archiving a registry origin keeps its exact records in the shared
// partition of the history; a large native record is not a journal fault.
func TestQualClaudeExt6RegistryArchiveKeepsLargeNativeRecord(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	raw, hash, h := qualExt6LargeMeta(t)
	consumer := n.e.registryConsumer(hash)
	require.NoError(t, n.e.retention.archiveSeparateWindowOrigins([]finalityEvidencePin{
		{Unit: dataRetriever.MetaBlockUnit, Hash: hash, Epoch: h.epoch, Record: raw, Consumers: [][]byte{consumer}}}))
	require.Zero(t, n.e.windowStore.ackBytes)
	require.Greater(t, n.e.windowStore.usedBytes, len(raw))
	n, err = n.reopen()
	require.NoError(t, err)
	got, err := n.e.retention.read(dataRetriever.MetaBlockUnit, 0, hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	// The registry class's last use releases it, freeing the shared bytes.
	require.NoError(t, n.e.ReleaseNativeRecord(dataRetriever.MetaBlockUnit, hash, consumer))
	require.Zero(t, n.e.windowStore.usedBytes)
}

// Site 5 capacity: a full shared partition refuses as the window's own
// capacity (confined), never as a journal-frame fault.
func TestQualClaudeExt6RegistryArchiveCapacityIsConfined(t *testing.T) {
	sel := ext6Selection(ext6TestAckBytes, ext6TestAckEntries)
	sel.Bytes = 4096
	n, err := ext6Open(t, t.TempDir(), true, sel)
	require.NoError(t, err)
	raw, hash, h := qualExt6LargeMeta(t)
	err = n.e.retention.archiveSeparateWindowOrigins([]finalityEvidencePin{
		{Unit: dataRetriever.MetaBlockUnit, Hash: hash, Epoch: h.epoch, Record: raw, Consumers: [][]byte{n.e.registryConsumer(hash)}}})
	require.ErrorIs(t, err, errNativeWindowCapacity)
	require.True(t, nativeHistoryFaultConfined(nativeWindowStep("reconcile registry", err)))
	require.Empty(t, n.e.retention.entries)
}

// Partition isolation: a full ACK partition leaves window admission, window
// reads and the shared budget unaffected.
func TestQualClaudeExt6FullAckPartitionLeavesWindowUnaffected(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(4096, 16))
	require.NoError(t, err)
	err = n.e.retention.retainRegistrationAck(ext6Leg("a"), []drwa.RegistrationAckRecordSnapshot{ext6LargeMetaRecord(t)})
	require.ErrorIs(t, err, errNativeWindowCapacity)
	require.NoError(t, n.e.retention.retainRegistrationAck(ext6Leg("b"), ext6Nodes("fill", 1, 3000)))
	require.ErrorIs(t, n.e.retention.retainRegistrationAck(ext6Leg("c"), ext6Nodes("over", 1, 3000)), errNativeWindowCapacity)
	require.Zero(t, n.e.windowStore.usedBytes)

	raw, hash, _ := qualExt6LargeMeta(t)
	header, err := process.UnmarshalHeader(core.MetachainShardId, n.e.marshaller, raw)
	require.NoError(t, err)
	require.NoError(t, n.e.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, header, hash, raw, nil, nil))
	got, err := n.e.windowStore.read(dataRetriever.MetaBlockUnit, hash, nil)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	require.Nil(t, n.e.windowFault)
}

// Without an admitted ACK bound the holds keep the journal frame's existing
// bound (no new value): a record beyond it is a capacity refusal.
func TestQualClaudeExt6UnselectedAckBoundKeepsFrameBound(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(0, 0))
	require.NoError(t, err)
	require.Equal(t, nativeWindowLimits{bytes: n.e.retention.maxBytes, entries: n.e.retention.maxEntries}, n.e.windowStore.ackLimits)
	err = n.e.retention.retainRegistrationAck(ext6Leg("a"), []drwa.RegistrationAckRecordSnapshot{ext6LargeMetaRecord(t)})
	require.ErrorIs(t, err, errNativeWindowCapacity)
}

// Releases never fail for capacity and free exactly their partition; the
// dismissal of a non-settled application (a reorg) frees its records.
func TestQualClaudeExt6ReleaseAndDismissFreeAckPartition(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	leg := ext6Leg("dismiss")
	leg.Leg, leg.Shard = 0, 0
	origin := claudeExt4Shard(t, 0, 40)
	records := append([]drwa.RegistrationAckRecordSnapshot{{Unit: dataRetriever.BlockHeaderUnit, Epoch: 7, Hash: origin.hash, Record: origin.raw}},
		ext6Nodes("path", 4, 1500)...)
	require.NoError(t, n.e.retention.retainRegistrationAck(leg, records))
	require.NotZero(t, n.e.windowStore.ackEntries)
	require.NoError(t, n.e.retention.dismissRegistrationAckApplication(leg, origin.hash))
	require.Zero(t, n.e.windowStore.ackBytes)
	require.Zero(t, n.e.windowStore.ackEntries)
	n, err = n.reopen()
	require.NoError(t, err)
	require.Empty(t, n.e.retention.entries)
	require.Empty(t, n.e.windowStore.journal)

	other := ext6Leg("release")
	require.NoError(t, n.e.retention.retainRegistrationAck(other, records))
	n.e.windowStore.ackLimits = nativeWindowLimits{bytes: 1, entries: 1} // now over its bound
	require.NoError(t, n.e.retention.releaseRegistrationAck(other.Consumer, other.Outcome))
	require.Zero(t, n.e.windowStore.ackBytes)
}

// A pin shared by a registry origin and a LEG is charged to each partition
// separately; releasing one leaves the other's copy intact.
func TestQualClaudeExt6SharedPinChargedPerPartition(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	raw, hash, h := qualExt6LargeMeta(t)
	consumer := n.e.registryConsumer(hash)
	require.NoError(t, n.e.retention.archiveSeparateWindowOrigins([]finalityEvidencePin{
		{Unit: dataRetriever.MetaBlockUnit, Hash: hash, Epoch: h.epoch, Record: raw, Consumers: [][]byte{consumer}}}))
	shared := n.e.windowStore.usedBytes
	leg := ext6Leg("both")
	require.NoError(t, n.e.retention.retainRegistrationAck(leg, []drwa.RegistrationAckRecordSnapshot{ext6LargeMetaRecord(t)}))
	require.Equal(t, shared, n.e.windowStore.usedBytes, "an ACK reference never grows the shared partition")
	require.Greater(t, n.e.windowStore.ackBytes, len(raw))
	n, err = n.reopen()
	require.NoError(t, err)
	require.Len(t, n.e.retention.entries, 1)
	require.Len(t, n.e.retention.entries[0].Consumers, 2)
	require.NoError(t, n.e.retention.releaseRegistrationAck(leg.Consumer, leg.Outcome))
	require.Zero(t, n.e.windowStore.ackBytes)
	require.Equal(t, shared, n.e.windowStore.usedBytes)
	got, err := n.e.retention.read(dataRetriever.MetaBlockUnit, 0, hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
}

// Pins still in the frame (earlier layout) move into the history in one
// batch at installation; an interrupted move is completed; a frame that
// disagrees with the stored pins is not continuous.
func TestQualClaudeExt6FramePinsMoveOnInstall(t *testing.T) {
	dir := t.TempDir()
	chain := dataRetriever.NewChainStorer()
	hasher := blake2b.NewBlake2b()
	p, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, true)
	require.NoError(t, err)
	leg := ext6Leg("frame")
	small := ext6Nodes("frame", 2, 600)
	require.NoError(t, p.retainRegistrationAck(leg, small))
	require.NoError(t, chain.CloseAll())

	// Reopen the persisted frame and install a fresh history over it.
	chain = dataRetriever.NewChainStorer()
	p, err = openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, false)
	require.NoError(t, err)
	e := &drwaFinalityEvidence{storage: chain, retention: p, hasher: hasher, marshaller: &marshal.GogoProtoMarshalizer{},
		windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags(), nativeHistorySelection: ext6Selection(ext6TestAckBytes, ext6TestAckEntries)}
	frame := append([]finalityEvidencePin(nil), p.entries...)
	path := dir + "/" + nativeWindowDirectory
	history, err := openNativeHistory(path, hasher.Size(), nativeWindowLimits{bytes: 1 << 20, entries: 64},
		nativeWindowLimits{bytes: 1 << 20, entries: 64}, 10, true, false, nil)
	require.NoError(t, err)
	require.NoError(t, p.adoptFramePins(history, frame, nil))
	native, err := p.loadNativeJournal(history, e.verifyStoredJournalRecord)
	require.NoError(t, err)
	require.Equal(t, frame, native)
	// An interrupted move: the identical set is accepted, a different one is not.
	require.NoError(t, p.adoptFramePins(history, frame, native))
	require.ErrorIs(t, p.adoptFramePins(history, frame[:1], native), errNativeWindowContinuity)
	require.NoError(t, history.Close())
	require.NoError(t, chain.CloseAll())
}

// The full install path: a frame with pins under a fresh history moves them
// and empties the frame; the restart reads them from the history.
func TestQualClaudeExt6InstallMovesFramePins(t *testing.T) {
	dir := t.TempDir()
	chain := dataRetriever.NewChainStorer()
	hasher := blake2b.NewBlake2b()
	p, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, true)
	require.NoError(t, err)
	leg := ext6Leg("install")
	small := ext6Nodes("install", 2, 600)
	require.NoError(t, p.retainRegistrationAck(leg, small))
	e := &drwaFinalityEvidence{storage: chain, retention: p, hasher: hasher, marshaller: &marshal.GogoProtoMarshalizer{},
		windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags(), nativeHistorySelection: ext6Selection(ext6TestAckBytes, ext6TestAckEntries)}
	require.NoError(t, e.installNativeWindow(&config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir}, qualEvidenceDBConfig().MaxOpenFiles))
	raw, err := p.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, []byte("[]"), raw)
	require.Len(t, e.windowStore.journal, len(small))
	require.NoError(t, chain.CloseAll())

	n, err := ext6Open(t, dir, false, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	got := ext6SourceRecords(t, n.e, leg)
	for _, r := range small {
		require.Equal(t, r.Record, got[string(r.Hash)])
	}
}

// A stored pin whose bytes are not its identity's record, or a malformed
// value, refuses the restart: continuity of the history is unproved.
func TestQualClaudeExt6TamperedStoredPinRefusesRestart(t *testing.T) {
	for name, tamper := range map[string]func([]byte) []byte{
		"record":   func(v []byte) []byte { v[len(v)-1] ^= 1; return v },
		"metadata": func(v []byte) []byte { v[5] ^= 1; return v },
		"length":   func(v []byte) []byte { v[0] = 0xff; return v },
		// A canonical metadata whose stored size disagrees with its record.
		"stored size": func(v []byte) []byte {
			size := binary.BigEndian.Uint32(v)
			meta, record := v[4:4+size], v[4+size:]
			stored := fmt.Sprintf(`"Stored":%d`, len(record))
			changed := bytes.Replace(meta, []byte(stored), []byte(fmt.Sprintf(`"Stored":%d`, len(record)+1)), 1)
			if bytes.Equal(changed, meta) {
				panic("stored size not found")
			}
			out := binary.BigEndian.AppendUint32(nil, uint32(len(changed)))
			return append(append(out, changed...), record...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
			require.NoError(t, err)
			leg := ext6Leg("tamper")
			require.NoError(t, n.e.retention.retainRegistrationAck(leg, ext6Nodes("tamper", 1, 700)))
			stored, err := n.e.windowStore.readJournal()
			require.NoError(t, err)
			require.Len(t, stored, 1)
			require.NoError(t, n.e.windowStore.db.Put(stored[0].key, tamper(bytes.Clone(stored[0].value)), nil))
			_, err = n.reopen()
			require.Error(t, err)
			require.True(t, errors.Is(err, errNativeWindowContinuity) || errors.Is(err, errNativeWindowConflict), err.Error())
		})
	}
}

// A journal key whose partition use exceeds its bound at restart refuses as
// capacity (a lowered selection cannot silently drop held records).
func TestQualClaudeExt6RestartOverAckBoundRefuses(t *testing.T) {
	dir := t.TempDir()
	n, err := ext6Open(t, dir, true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	require.NoError(t, n.e.retention.retainRegistrationAck(ext6Leg("a"), ext6Nodes("over", 2, 2000)))
	require.NoError(t, n.chain.CloseAll())
	_, err = ext6Open(t, dir, false, ext6Selection(1024, ext6TestAckEntries))
	require.ErrorIs(t, err, errNativeWindowCapacity)
}

// Site 1 prepare path, entry 326 and the capacity/integrity split: capacity
// refuses only this hold (logged, counted, nothing revoked); a closed store is
// a confined fault (degraded, revocation persisted, ACK evidence fails
// closed, restart refused); any other fault keeps refusing the commit.
func TestQualClaudeExt6HoldFaultClassification(t *testing.T) {
	origin := claudeExt4Shard(t, 0, 50)
	for _, capacity := range []error{fmt.Errorf("hold: %w", errNativeWindowCapacity), errNativeWindowCapacity} {
		n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
		require.NoError(t, err)
		require.NoError(t, n.e.RecordRegistrationAckHoldFault(ext6HoldFault(origin.header, capacity)))
		require.Nil(t, n.e.windowFault)
		require.False(t, n.e.windowRevoked)
		require.Equal(t, 1, n.counted[metricDRWARegistrationAckHoldCapacityRefusals])
		require.Zero(t, n.counted[metricDRWANativeHistoryStatus+"="+nativeHistoryStatusDegraded])
		require.NoError(t, n.e.RetainRegistrationAck(x52RetentionSelection(t, ext6Leg("after"), []drwa.RegistrationAckRecordSnapshot{ext6LargeMetaRecord(t)})))
		_, err = n.reopen()
		require.NoError(t, err, "a capacity refusal never blocks restart")
	}

	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	conflict := fmt.Errorf("hold: %w", errNativeWindowConflict)
	require.ErrorIs(t, n.e.RecordRegistrationAckHoldFault(ext6HoldFault(origin.header, conflict)), errNativeWindowConflict)
	require.ErrorIs(t, n.e.RecordRegistrationAckHoldFault(ext6HoldFault(origin.header, drwa.ErrFinalityImport)), drwa.ErrFinalityImport)
	require.Nil(t, n.e.windowFault, "a non-confined fault is not recorded here and keeps refusing the commit")

	leg := ext6Leg("held")
	require.NoError(t, n.e.retention.retainRegistrationAck(leg, ext6Nodes("held", 1, 500)))
	require.NoError(t, n.e.RecordRegistrationAckHoldFault(ext6HoldFault(origin.header, fmt.Errorf("hold: %w", leveldb.ErrClosed))))
	require.NotNil(t, n.e.windowFault)
	require.True(t, n.e.windowRevoked)
	require.Equal(t, 1, n.counted[metricDRWANativeHistoryStatus+"="+nativeHistoryStatusDegraded])
	require.Zero(t, n.counted["stop"])
	require.ErrorIs(t, n.e.RetainRegistrationAck(x52RetentionSelection(t, ext6Leg("late"), []drwa.RegistrationAckRecordSnapshot{ext6LargeMetaRecord(t)})), drwa.ErrFinalityImport)
	_, err = n.e.RegistrationAckSourceRecords(leg)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	_, err = n.reopen()
	require.ErrorIs(t, err, errNativeWindowContinuity)

	legacy := &drwaFinalityEvidence{retention: n.e.retention}
	require.ErrorIs(t, legacy.RecordRegistrationAckHoldFault(ext6HoldFault(origin.header, errNativeWindowCapacity)), errNativeWindowCapacity,
		"the legacy layout keeps refusing the commit")
}

// A hold refused for capacity is not barred: the existing later capture
// route can hold the same exact source once capacity frees; a record that is
// not the native node of its identity is still refused.
func TestQualClaudeExt6CapacityRefusedHoldCompletesLater(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(4096, 64))
	require.NoError(t, err)
	first := ext6Leg("first")
	require.NoError(t, n.e.retention.retainRegistrationAck(first, ext6Nodes("first", 1, 3000)))
	leg := ext6Leg("later")
	records := ext6Nodes("later", 1, 2000)
	selected := x52RetentionSelection(t, leg, records)
	err = n.e.RetainRegistrationAck(selected)
	require.ErrorIs(t, err, errNativeWindowCapacity)
	require.NoError(t, n.e.RecordRegistrationAckHoldFault(ext6HoldFault(claudeExt4Shard(t, 0, 51).header, err)))
	require.NoError(t, n.e.retention.releaseRegistrationAck(first.Consumer, first.Outcome))
	require.NoError(t, n.e.RetainRegistrationAck(selected))
	require.Equal(t, records[0].Record, ext6SourceRecords(t, n.e, leg)[string(records[0].Hash)])

	missing := ext6Leg("missing")
	absent := ext6Nodes("absent", 1, 200)
	absent[0].Record = []byte("not the node of this identity")
	require.ErrorIs(t, n.e.RetainRegistrationAck(x52RetentionSelection(t, missing, absent)), drwa.ErrFinalityImport)
}

// The ACK partition's entry bound refuses like its byte bound, and leaves
// the shared partition untouched.
func TestQualClaudeExt6AckPartitionEntryBound(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, 3))
	require.NoError(t, err)
	require.NoError(t, n.e.retention.retainRegistrationAck(ext6Leg("three"), ext6Nodes("three", 3, 100)))
	require.Equal(t, 3, n.e.windowStore.ackEntries)
	require.ErrorIs(t, n.e.retention.retainRegistrationAck(ext6Leg("fourth"), ext6Nodes("fourth", 1, 100)), errNativeWindowCapacity)
	require.Equal(t, 3, n.e.windowStore.ackEntries)
	require.Zero(t, n.e.windowStore.entries)
}

// A source path over the evidence frame is a capacity refusal of that hold
// (logged with its own reason, counted, nothing revoked); a plain
// registration refusal keeps refusing the commit.
func TestQualClaudeExt6HoldOverEvidenceClassification(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	origin := claudeExt4Shard(t, 0, 52)
	over := fmt.Errorf("%w: %w", drwa.ErrRegistrationAckHoldOverEvidence, drwa.ErrRegistrationAckUnavailable)
	require.NoError(t, n.e.RecordRegistrationAckHoldFault(ext6HoldFault(origin.header, over)))
	require.Equal(t, 1, n.counted[metricDRWARegistrationAckHoldCapacityRefusals])
	require.Nil(t, n.e.windowFault)
	require.False(t, n.e.windowRevoked)
	require.ErrorIs(t, n.e.RecordRegistrationAckHoldFault(ext6HoldFault(origin.header, drwa.ErrRegistrationAckUnavailable)), drwa.ErrRegistrationAckUnavailable)
	require.Equal(t, 1, n.counted[metricDRWARegistrationAckHoldCapacityRefusals])
	require.Nil(t, n.e.windowFault)
	// Without the owner's fault naming the block nothing is classified.
	require.ErrorIs(t, n.e.RecordRegistrationAckHoldFault(over), drwa.ErrRegistrationAckHoldOverEvidence)
	require.Equal(t, 1, n.counted[metricDRWARegistrationAckHoldCapacityRefusals])
	_, err = n.reopen()
	require.NoError(t, err)
}

// ext6HoldFault is the fault the original application owner reports.
func ext6HoldFault(header data.HeaderHandler, err error) error {
	return &process.DRWANativeWindowFault{Operation: "hold registration ACK source", SelfShard: header.GetShardID(),
		HeaderShard: header.GetShardID(), Epoch: header.GetEpoch(), Round: header.GetRound(), Nonce: header.GetNonce(), Err: err}
}
