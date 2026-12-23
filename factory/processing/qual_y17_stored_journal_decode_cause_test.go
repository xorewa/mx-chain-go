package processing

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

// These are the exact record units verified when a retained native journal
// is loaded at startup. An undecodable local record must still refuse
// continuity while exposing the decoder failure that caused the refusal.
func TestQualY17StoredJournalRecordDecodeCause(t *testing.T) {
	for _, unit := range []dataRetriever.UnitType{dataRetriever.ProofsUnit, dataRetriever.ExecutionResultsUnit} {
		t.Run(unit.String(), func(t *testing.T) {
			cause := errors.New("synthetic stored native record decode failure")
			hasher := blake2b.NewBlake2b()
			e := &drwaFinalityEvidence{hasher: hasher, marshaller: &marshallerMock.MarshalizerStub{
				UnmarshalCalled: func(interface{}, []byte) error { return cause },
			}}
			pin := finalityEvidencePin{Unit: unit, Hash: hasher.Compute("stored origin")}
			err := e.verifyStoredJournalRecord(pin, []byte{0xff})
			require.ErrorIs(t, err, errNativeWindowContinuity)
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}

func TestQualY17MissingNativeContinuityWitnessKeepsReadCause(t *testing.T) {
	path := filepath.Join(t.TempDir(), "native-history")
	limits := nativeWindowLimits{bytes: 1 << 20, entries: 10}
	history, err := openNativeHistory(path, 32, limits, limits, 1, true, false, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, history.Close()) })
	retention := &drwaFinalityEvidenceRetention{}
	err = retention.commitNativeWindow(history, true, false, []byte{2})
	require.ErrorIs(t, err, errNativeWindowContinuity)
	require.ErrorIs(t, err, leveldb.ErrNotFound)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestQualY17StoredJournalDecodeCauseOnColdReopen(t *testing.T) {
	for _, unit := range []dataRetriever.UnitType{dataRetriever.ProofsUnit, dataRetriever.ExecutionResultsUnit} {
		t.Run(unit.String(), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "native-history")
			limits := nativeWindowLimits{bytes: 1 << 20, entries: 10}
			history, err := openNativeHistory(path, 32, limits, limits, 1, true, false, nil)
			require.NoError(t, err)
			cause := errors.New("synthetic stored native record decode failure")
			hasher := blake2b.NewBlake2b()
			e := &drwaFinalityEvidence{hasher: hasher, marshaller: &marshallerMock.MarshalizerStub{
				UnmarshalCalled: func(interface{}, []byte) error { return cause },
			}}
			record := []byte{0xff}
			pin := finalityEvidencePin{Unit: unit, Hash: hasher.Compute("stored origin"), Epoch: 1,
				Stored: len(record), Consumers: [][]byte{bytes.Repeat([]byte{3}, 32)}}
			meta, err := json.Marshal(pin)
			require.NoError(t, err)
			key := nativeJournalKey(nativeJournalShared, unit, pin.Hash)
			require.NoError(t, history.writeJournal([]nativeJournalWrite{{key: key,
				value: nativeJournalPart{meta: meta, record: record}.value()}}, nil))
			require.NoError(t, history.Close())
			history, err = openNativeHistory(path, 32, limits, limits, 1, false, false, nil)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, history.Close()) })
			retention := &drwaFinalityEvidenceRetention{hashBytes: 32, maxEntries: 10, maxBytes: 1 << 20}
			entries, err := retention.loadNativeJournal(history, e.verifyStoredJournalRecord)
			require.Nil(t, entries, "a failed verifier cannot publish retained pins")
			require.ErrorIs(t, err, errNativeWindowContinuity)
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}
