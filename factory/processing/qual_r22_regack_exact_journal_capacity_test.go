package processing

import (
	"bytes"
	"encoding/json"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

func TestQualR22RegistrationAckExactJournalCapacityAndLastUse(t *testing.T) {
	const capBytes = 8192
	const unit = dataRetriever.BlockHeaderUnit
	hasher, codec := blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{}
	dir := t.TempDir()
	limits := config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: capBytes}
	open := func(fresh bool) (*dataRetriever.ChainStorer, *drwaFinalityEvidenceRetention) {
		t.Helper()
		chain := dataRetriever.NewChainStorer()
		pins, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hasher.Size(), limits, fresh)
		require.NoError(t, err)
		require.Equal(t, capBytes, pins.maxBytes)
		return chain, pins
	}
	chain, pins := open(true)
	t.Cleanup(func() { require.NoError(t, chain.CloseAll()) })
	accounts := qualSP225GenesisStore(t)
	root, err := accounts.RootHash()
	require.NoError(t, err)
	journal := accounts.JournalLen()
	stateless := func() {
		t.Helper()
		got, err := accounts.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, got)
		require.Equal(t, journal, accounts.JournalLen())
	}
	ref := func(label string) drwa.RegistrationAckReferenceSnapshot {
		return drwa.RegistrationAckReferenceSnapshot{
			Consumer: hasher.Compute(label + " consumer"),
			Effect:   hasher.Compute(label + " effect"),
			Outcome:  hasher.Compute(label + " outcome"),
			Token:    []byte("synthetic local storage fixture"),
		}
	}
	first, last, excess := ref("first"), ref("last"), ref("excess")

	// These are synthetic metadata inputs to the private storage primitive.
	// No opaque native registration authority or completion is constructed.
	encoded := func(record drwa.RegistrationAckRecordSnapshot, refs ...drwa.RegistrationAckReferenceSnapshot) []byte {
		t.Helper()
		sorted := append([]drwa.RegistrationAckReferenceSnapshot(nil), refs...)
		sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i].Consumer, sorted[j].Consumer) < 0 })
		consumers := make([][]byte, len(sorted))
		for i, r := range sorted {
			consumers[i] = r.Consumer
		}
		raw, err := json.Marshal([]finalityEvidencePin{{Unit: record.Unit, Hash: record.Hash, Epoch: record.Epoch,
			Record: record.Record, Consumers: consumers, Registration: sorted}})
		require.NoError(t, err)
		return raw
	}
	var record drwa.RegistrationAckRecordSnapshot
	var full []byte
	// Pick the JSON epoch width independently of the record's base64 padding.
	// This builds a real serialized header at exactly the storage boundary.
	for _, epoch := range []uint32{2, 20, 200, 2000} {
		makeRecord := func(n int) drwa.RegistrationAckRecordSnapshot {
			t.Helper()
			h := &block.HeaderV3{Epoch: epoch, Nonce: 33, Round: 43, ChainID: bytes.Repeat([]byte{'s'}, n),
				LastExecutionResult: &block.ExecutionResultInfo{}}
			raw, err := codec.Marshal(h)
			require.NoError(t, err)
			return drwa.RegistrationAckRecordSnapshot{Unit: unit, Epoch: epoch, Hash: hasher.Compute(string(raw)), Record: raw}
		}
		size := sort.Search(capBytes, func(n int) bool { return len(encoded(makeRecord(n), first, last)) >= capBytes })
		record = makeRecord(size)
		full = encoded(record, first, last)
		if len(full) == capBytes {
			break
		}
	}
	require.Len(t, full, capBytes)
	require.Less(t, len(record.Record), capBytes)
	require.Greater(t, len(encoded(record, first, last, excess)), capBytes)
	source := &drwaFinalityEvidence{retention: pins, hasher: hasher, marshaller: codec}
	require.NoError(t, source.verifyRetainedWriterRecord(unit, record.Shard, record.Epoch, record.Hash, record.Record))

	snapshot := func() []byte {
		t.Helper()
		raw, err := pins.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, err)
		return bytes.Clone(raw)
	}
	readback := func(wantRefs ...drwa.RegistrationAckReferenceSnapshot) {
		t.Helper()
		got, err := pins.read(unit, record.Epoch, record.Hash)
		require.NoError(t, err)
		require.Equal(t, record.Record, got)
		refs, err := pins.registrationAckReferences()
		require.NoError(t, err)
		require.ElementsMatch(t, wantRefs, refs)
		require.Equal(t, encoded(record, wantRefs...), snapshot())
		stateless()
	}
	require.NoError(t, pins.retainRegistrationAck(first, []drwa.RegistrationAckRecordSnapshot{record}))
	readback(first)
	require.NoError(t, pins.retainRegistrationAck(last, []drwa.RegistrationAckRecordSnapshot{record}))
	readback(first, last)
	require.Equal(t, full, snapshot())
	require.Equal(t, drwa.ErrFinalityImport, pins.retainRegistrationAck(excess, []drwa.RegistrationAckRecordSnapshot{record}))
	readback(first, last)
	require.NoError(t, pins.retainRegistrationAck(last, []drwa.RegistrationAckRecordSnapshot{record}))
	require.Equal(t, full, snapshot())

	require.NoError(t, chain.CloseAll())
	chain, pins = open(false)
	readback(first, last)
	require.Equal(t, drwa.ErrFinalityImport, pins.release(unit, record.Hash, last.Consumer))
	require.Equal(t, drwa.ErrFinalityImport, pins.releaseRegistrationAck(last.Consumer, first.Outcome))
	readback(first, last)
	require.NoError(t, pins.releaseRegistrationAck(first.Consumer, first.Outcome))
	readback(last)
	require.NoError(t, pins.releaseRegistrationAck(last.Consumer, last.Outcome))
	require.Equal(t, []byte("[]"), snapshot())
	got, err := pins.read(unit, record.Epoch, record.Hash)
	require.Equal(t, storage.ErrKeyNotFound, err)
	require.Nil(t, got)
	stateless()
}
