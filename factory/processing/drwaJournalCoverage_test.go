package processing

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

// The journal owns two separately bounded partitions. A failed batch must
// leave both the durable records and their in-memory accounting unchanged.
func TestY10NativeJournalBatchAccountingAndRefusal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "native-history")
	limits := nativeWindowLimits{bytes: 130, entries: 1}
	owner, err := openNativeHistory(path, 32, limits, limits, 1, true, false, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owner.Close()) })
	key := func(class byte, marker byte) []byte {
		return nativeJournalKey(class, dataRetriever.ProofsUnit, bytes.Repeat([]byte{marker}, 32))
	}
	shared := nativeJournalWrite{key: key(nativeJournalShared, 1), value: []byte("shared")}
	ack := nativeJournalWrite{key: key(nativeJournalAck, 2), value: []byte("ack")}
	require.NoError(t, owner.writeJournal([]nativeJournalWrite{shared, ack}, nil))
	baseline, err := owner.readJournal()
	require.NoError(t, err)
	require.ElementsMatch(t, []nativeJournalWrite{shared, ack}, baseline)
	require.Equal(t, 1, owner.entries)
	require.Equal(t, 1, owner.ackEntries)
	sharedBytes, ackBytes := owner.usedBytes, owner.ackBytes

	assertUnchanged := func(t *testing.T) {
		t.Helper()
		got, readErr := owner.readJournal()
		require.NoError(t, readErr)
		require.ElementsMatch(t, baseline, got)
		require.Equal(t, sharedBytes, owner.usedBytes)
		require.Equal(t, ackBytes, owner.ackBytes)
		require.Equal(t, 1, owner.entries)
		require.Equal(t, 1, owner.ackEntries)
	}
	for _, tc := range []struct {
		name    string
		puts    []nativeJournalWrite
		deletes [][]byte
		want    error
	}{
		{"invalid key after delete", []nativeJournalWrite{{key: []byte("invalid"), value: []byte("x")}}, [][]byte{shared.key}, errNativeWindowConflict},
		{"empty value after delete", []nativeJournalWrite{{key: shared.key}}, [][]byte{shared.key}, errNativeWindowConflict},
		{"shared partition full", []nativeJournalWrite{{key: key(nativeJournalShared, 3), value: []byte("x")}}, [][]byte{ack.key}, errNativeWindowCapacity},
		{"ack partition full", []nativeJournalWrite{{key: key(nativeJournalAck, 4), value: []byte("x")}}, [][]byte{shared.key}, errNativeWindowCapacity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, owner.writeJournal(tc.puts, tc.deletes), tc.want)
			assertUnchanged(t)
		})
	}

	// A replacement is allowed at the entry bound, and deleting a missing
	// record is a no-op. The counters must follow the committed value.
	replacement := nativeJournalWrite{key: shared.key, value: []byte("new shared")}
	require.NoError(t, owner.writeJournal([]nativeJournalWrite{replacement}, [][]byte{key(nativeJournalShared, 9)}))
	require.Equal(t, 1, owner.entries)
	require.Equal(t, sharedBytes+len(replacement.value)-len(shared.value), owner.usedBytes)
	require.NoError(t, owner.writeJournal(nil, [][]byte{shared.key}))
	require.Zero(t, owner.entries)
	require.Zero(t, owner.usedBytes)
	require.Equal(t, 1, owner.ackEntries)
	require.NoError(t, owner.writeJournal(nil, [][]byte{shared.key}))

	// The same committed state is recovered by the native startup loader.
	require.NoError(t, owner.Close())
	owner, err = openNativeHistory(path, 32, limits, limits, 1, false, false, nil)
	require.NoError(t, err)
	got, err := owner.readJournal()
	require.NoError(t, err)
	require.Equal(t, []nativeJournalWrite{ack}, got)
	require.Zero(t, owner.entries)
	require.Equal(t, 1, owner.ackEntries)

	owner.failure = errors.New("SYNTHETIC journal failure")
	require.ErrorIs(t, owner.writeJournal(nil, nil), owner.failure)
	_, err = owner.readJournal()
	require.ErrorIs(t, err, owner.failure)
	owner.failure = nil
	owner.closed = true
	require.ErrorIs(t, owner.writeJournal(nil, nil), leveldb.ErrClosed)
	_, err = owner.readJournal()
	require.ErrorIs(t, err, leveldb.ErrClosed)
	owner.closed = false
}

func TestY10RetentionValidationRejectsInvalidProtectedOwners(t *testing.T) {
	p := &drwaFinalityEvidenceRetention{hashBytes: 32, maxBytes: 4096, maxEntries: 4}
	consumer := bytes.Repeat([]byte{4}, 32)
	hash := bytes.Repeat([]byte{5}, 32)
	base := finalityEvidencePin{Unit: dataRetriever.MetaBlockUnit, Hash: hash,
		Record: []byte("SYNTHETIC native record"), Consumers: [][]byte{consumer}}
	for _, tc := range []struct {
		name string
		edit func(*finalityEvidencePin)
	}{
		{"protected proof has no checkpoint role", func(pin *finalityEvidencePin) {
			pin.Unit = dataRetriever.ProofsUnit
			pin.ProtectedConsumers = [][]byte{consumer}
		}},
		{"genesis protection requires a protected consumer", func(pin *finalityEvidencePin) {
			pin.ProtectedGenesis = true
		}},
		{"invalid registration identity", func(pin *finalityEvidencePin) {
			pin.Registration = []drwa.RegistrationAckReferenceSnapshot{{Consumer: consumer}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pin := base
			tc.edit(&pin)
			require.ErrorIs(t, p.validateEntries([]finalityEvidencePin{pin}), drwa.ErrFinalityImport)
		})
	}
}

func TestY10NativeJournalLoaderRefusesMalformedOrUnverifiedRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "native-history")
	limits := nativeWindowLimits{bytes: 1 << 20, entries: 10}
	history, err := openNativeHistory(path, 32, limits, limits, 1, true, false, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, history.Close()) })
	pin := ext6ForeignAckPart(t)
	retention := &drwaFinalityEvidenceRetention{hashBytes: 32, maxEntries: 10, maxBytes: 1 << 20}
	verify := func(_ finalityEvidencePin, record []byte) error {
		require.NotEmpty(t, record)
		return nil
	}
	require.NoError(t, history.writeJournal([]nativeJournalWrite{pin}, nil))
	loaded, err := retention.loadNativeJournal(history, verify)
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	require.Equal(t, pin.key[len(nativeJournalPrefix)+2:], loaded[0].Hash)
	require.NotEmpty(t, loaded[0].Record)

	invalidJSON := bytes.Clone(pin.value)
	invalidJSON[4] = '!'
	oversize := bytes.Clone(pin.value)
	binary.BigEndian.PutUint32(oversize[:4], uint32(len(oversize)))
	metaSize := int(binary.BigEndian.Uint32(pin.value[:4]))
	metadata, record := pin.value[4:4+metaSize], pin.value[4+metaSize:]
	noncanonical := nativeJournalPart{meta: append(bytes.Clone(metadata), ' '), record: record}.value()
	var foreign finalityEvidencePin
	require.NoError(t, json.Unmarshal(metadata, &foreign))
	foreign.Hash = bytes.Repeat([]byte{99}, 32)
	foreignMeta, err := json.Marshal(foreign)
	require.NoError(t, err)
	wrongHash := nativeJournalPart{meta: foreignMeta, record: record}.value()
	var ackMetadata finalityEvidencePin
	require.NoError(t, json.Unmarshal(metadata, &ackMetadata))
	ackMetadata.Registration, ackMetadata.Anchor = nil, nil
	ackMeta, err := json.Marshal(ackMetadata)
	require.NoError(t, err)
	ackWithoutOwner := nativeJournalPart{meta: ackMeta, record: record}.value()
	for _, tc := range []struct {
		name  string
		value []byte
	}{
		{"short length prefix", []byte{1, 2, 3}},
		{"zero metadata length", []byte{0, 0, 0, 0, 1}},
		{"oversized metadata length", oversize},
		{"invalid metadata JSON", invalidJSON},
		{"noncanonical metadata JSON", noncanonical},
		{"metadata names another native hash", wrongHash},
		{"ACK partition has no registration or anchor", ackWithoutOwner},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, history.writeJournal([]nativeJournalWrite{{key: pin.key, value: tc.value}}, nil))
			entries, loadErr := retention.loadNativeJournal(history, verify)
			require.ErrorIs(t, loadErr, errNativeWindowConflict)
			require.Nil(t, entries, "invalid journal bytes cannot publish a partial pin set")
		})
	}
	require.NoError(t, history.writeJournal([]nativeJournalWrite{pin}, nil))
	fault := errors.New("SYNTHETIC record verification failed")
	entries, err := retention.loadNativeJournal(history, func(finalityEvidencePin, []byte) error { return fault })
	require.ErrorIs(t, err, fault)
	require.Nil(t, entries)
	entries, err = retention.loadNativeJournal(history, verify)
	require.NoError(t, err)
	require.Equal(t, loaded, entries, "a failed load does not corrupt the durable journal")
	history.failure = errors.New("SYNTHETIC native history read failure")
	entries, err = retention.loadNativeJournal(history, verify)
	require.ErrorIs(t, err, history.failure)
	require.Nil(t, entries)
	history.failure = nil
}

func TestY10NativeJournalColdOpenRefusesInvalidPartitionKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "native-history")
	limits := nativeWindowLimits{bytes: 1024, entries: 4}
	owner, err := openNativeHistory(path, 32, limits, limits, 1, true, false, nil)
	require.NoError(t, err)
	key := nativeJournalKey(nativeJournalAck, dataRetriever.ProofsUnit, bytes.Repeat([]byte{8}, 32))
	key[len(nativeJournalPrefix)] = 'Z'
	require.NoError(t, owner.db.Put(key, []byte("SYNTHETIC corrupt partition"), nil))
	require.NoError(t, owner.Close())
	reopened, err := openNativeHistory(path, 32, limits, limits, 1, false, false, nil)
	require.ErrorIs(t, err, errNativeWindowConflict)
	require.Nil(t, reopened, "a corrupt on-disk journal key cannot become native history")
}
