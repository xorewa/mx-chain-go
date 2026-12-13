package processing

import (
	"reflect"
	"testing"
	"unsafe"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// This layout is a test-only injection at the retention owner's boundary. It
// grants no native selection or ACK authority: the test checks only how the
// owner handles exact detached records and preserves its durable journal.
// Keep the layout assertion so a change to the sealed type fails the test.
type x52RetentionSelectionLayout struct {
	reference drwa.RegistrationAckReferenceSnapshot
	records   []drwa.RegistrationAckRecordSnapshot
}

func x52RetentionSelection(t *testing.T, ref drwa.RegistrationAckReferenceSnapshot, records []drwa.RegistrationAckRecordSnapshot) *drwa.RegistrationAckRetainedSelection {
	t.Helper()
	layout := &x52RetentionSelectionLayout{reference: ref, records: records}
	require.Equal(t, unsafe.Sizeof(*layout), unsafe.Sizeof(drwa.RegistrationAckRetainedSelection{}))
	selected := (*drwa.RegistrationAckRetainedSelection)(unsafe.Pointer(layout))
	gotRef, gotRecords := selected.Snapshot()
	require.True(t, reflect.DeepEqual(ref, gotRef))
	require.True(t, reflect.DeepEqual(records, gotRecords))
	return selected
}

func TestQualX52RegistrationAckRetentionBoundary(t *testing.T) {
	hash := blake2b.NewBlake2b()
	mar := &marshal.GogoProtoMarshalizer{}
	ref := drwa.RegistrationAckReferenceSnapshot{Consumer: hash.Compute("x52 consumer"), Token: []byte("x52 token"), Effect: hash.Compute("x52 effect"), Outcome: hash.Compute("x52 outcome"), Leg: 0, Shard: 0}
	header := &block.HeaderV3{ShardID: 0, Epoch: 3, Nonce: 11, Round: 12, LastExecutionResult: &block.ExecutionResultInfo{}}
	headerRaw, err := mar.Marshal(header)
	require.NoError(t, err)
	headerHash := hash.Compute(string(headerRaw))
	headerRecord := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.BlockHeaderUnit, Shard: 0, Epoch: 3, Hash: headerHash, Record: headerRaw}
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: headerHash, HeaderEpoch: 3, HeaderNonce: 11, HeaderRound: 12}}
	resultRaw, err := mar.Marshal(result)
	require.NoError(t, err)
	resultRecord := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.ExecutionResultsUnit, Shard: 0, Epoch: 3, Hash: headerHash, Record: resultRaw}
	userRaw := []byte("native content-addressed node")
	userRecord := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.UserAccountsUnit, Shard: 0, Epoch: 3, Hash: hash.Compute(string(userRaw)), Record: userRaw}

	for _, tc := range []struct {
		name        string
		appShard    uint32
		selection   drwa.RegistrationAckReferenceSnapshot
		records     []drwa.RegistrationAckRecordSnapshot
		prehold     bool
		writer      bool
		wantError   bool
		wantEntries int
	}{
		{name: "application shard mismatch", appShard: 1, selection: ref, records: []drwa.RegistrationAckRecordSnapshot{headerRecord}, wantError: true},
		{name: "invalid user node hash", selection: ref, records: []drwa.RegistrationAckRecordSnapshot{{Unit: dataRetriever.UserAccountsUnit, Shard: 0, Epoch: 3, Hash: hash.Compute("wrong"), Record: userRaw}}, wantError: true},
		{name: "valid user node", selection: ref, records: []drwa.RegistrationAckRecordSnapshot{userRecord}, wantEntries: 1},
		{name: "invalid native writer record", selection: ref, records: []drwa.RegistrationAckRecordSnapshot{{Unit: dataRetriever.BlockHeaderUnit, Shard: 0, Epoch: 3, Hash: hash.Compute("wrong"), Record: headerRaw}}, wantError: true},
		{name: "unheld application origin", selection: ref, records: []drwa.RegistrationAckRecordSnapshot{resultRecord}, wantError: true},
		{name: "held application writer", selection: ref, records: []drwa.RegistrationAckRecordSnapshot{resultRecord}, prehold: true, writer: true, wantEntries: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := dataRetriever.NewChainStorer()
			t.Cleanup(func() { require.NoError(t, chain.CloseAll()) })
			limits := qualEvidenceLimits()
			limits.RecordBytes = 4096
			limits.AggregateBytes = 1 << 20
			pins, err := openDRWAFinalityEvidenceRetention(chain, t.TempDir(), qualEvidenceDBConfig(), hash.Size(), limits, true)
			require.NoError(t, err)
			if tc.prehold {
				require.NoError(t, pins.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{headerRecord}))
			}
			reads := 0
			store := &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
				reads++
				require.Equal(t, dataRetriever.ExecutionResultsUnit, unit)
				return &storageMock.StorerStub{GetFromEpochCalled: func(key []byte, epoch uint32) ([]byte, error) {
					require.Equal(t, headerHash, key)
					require.Equal(t, uint32(3), epoch)
					return resultRaw, nil
				}}, nil
			}}
			source := &drwaFinalityEvidence{retention: pins, hasher: hash, marshaller: mar, storage: store, registrationApplicationShard: &tc.appShard}
			selected := x52RetentionSelection(t, tc.selection, tc.records)
			err = source.RetainRegistrationAck(selected)
			if tc.wantError {
				require.ErrorIs(t, err, drwa.ErrFinalityImport)
			} else {
				require.NoError(t, err)
			}
			require.Len(t, pins.entries, tc.wantEntries)
			if tc.writer {
				require.Equal(t, 1, reads)
				got, readErr := pins.read(dataRetriever.ExecutionResultsUnit, 3, headerHash)
				require.NoError(t, readErr)
				require.Equal(t, resultRaw, got)
			} else {
				require.Zero(t, reads)
			}
		})
	}
}
