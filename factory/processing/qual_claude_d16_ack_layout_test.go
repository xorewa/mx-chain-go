package processing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// D16 under the EXT-6 layout: registration ACK holds live in the ACK
// partition of the separate native history, not in the 8 KiB frame. The D16
// retention observations must read that store too: they report a zero only
// when it holds no pin, and they count holds above the frame size.

// ext6ForeignAckPart is a well-formed ACK-partition journal value for a pin
// the owner does not hold (a write the owner's in-memory set does not
// reflect).
func ext6ForeignAckPart(t *testing.T) nativeJournalWrite {
	t.Helper()
	record := ext6Nodes("foreign", 1, 64)[0]
	pin := finalityEvidencePin{Unit: record.Unit, Hash: record.Hash, Epoch: record.Epoch, Record: record.Record,
		Consumers: [][]byte{ext6Leg("foreign").Consumer}, Registration: []drwa.RegistrationAckReferenceSnapshot{ext6Leg("foreign")}}
	parts, err := nativeJournalParts([]finalityEvidencePin{pin})
	require.NoError(t, err)
	require.Len(t, parts, 1)
	for key, part := range parts {
		return nativeJournalWrite{key: []byte(key), value: part.value()}
	}
	return nativeJournalWrite{}
}

// The installation receipt (read before the native history is installed)
// must not report the empty envelope while a native history directory under
// the same original root holds ACK holds, even though the frame store is new.
func TestQualD16AckLayoutInstallationSeesNativeAckPartition(t *testing.T) {
	root := t.TempDir()
	n, err := ext6Open(t, root, true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	require.NoError(t, n.e.retention.retainRegistrationAck(ext6Leg("a"), ext6Nodes("held", 2, 600)))
	require.NotZero(t, n.e.windowStore.ackEntries)
	require.NoError(t, n.chain.CloseAll())
	require.NoError(t, os.RemoveAll(filepath.Join(root, dataRetriever.DRWAFinalityEvidenceRetentionUnit.String())))
	service := dataRetriever.NewChainStorer()
	owner, err := openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), blake2b.NewBlake2b().Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, true)
	require.NoError(t, err)
	t.Cleanup(func() { _ = service.CloseAll() })
	require.Nil(t, owner.window)
	require.Empty(t, owner.entries)
	require.Nil(t, qualificationRetentionInstallation(service, owner, 1, root),
		"a native history with ACK holds under the original root is not an empty installation")
}

// Without a native history directory the frame-only reading is unchanged;
// without a root there is no absence evidence; an installed history is past
// the receipt boundary.
func TestQualD16AckLayoutInstallationBoundary(t *testing.T) {
	root := t.TempDir()
	service := dataRetriever.NewChainStorer()
	owner, err := openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), blake2b.NewBlake2b().Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, true)
	require.NoError(t, err)
	t.Cleanup(func() { _ = service.CloseAll() })
	got := qualificationRetentionInstallation(service, owner, 1, root)
	require.NotNil(t, got)
	empty := sha256.Sum256([]byte("[]"))
	require.Equal(t, hex.EncodeToString(empty[:]), *got.Snapshot.Hex)
	require.Zero(t, *got.Scope.Count.Count)
	owner.mut.Lock()
	frameBound := owner.maxBytes
	owner.maxBytes = 1 // Even the encoded empty frame cannot fit.
	owner.mut.Unlock()
	require.Nil(t, owner.qualificationRetainedACKs(1), "an oversized local frame cannot report a false zero")
	owner.mut.Lock()
	owner.maxBytes = frameBound
	owner.mut.Unlock()
	restored := owner.qualificationRetainedACKs(1)
	require.NotNil(t, restored)
	require.Equal(t, *got.Snapshot.Hex, *restored.Snapshot.Hex)
	require.Zero(t, *restored.Scope.Count.Count)
	require.Nil(t, qualificationRetentionInstallation(service, owner, 1, ""), "no root, no absence evidence")
	require.Nil(t, qualificationRetentionInstallation(service, owner, 1, "relative"), "no absolute root, no absence evidence")

	installedRoot := t.TempDir()
	n, err := ext6Open(t, installedRoot, true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	installed := dataRetriever.NewChainStorer()
	installed.AddStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit, n.e.retention.store)
	require.Nil(t, qualificationRetentionInstallation(installed, n.e.retention, 1, installedRoot))
	require.Nil(t, qualificationRetentionInstallation(installed, n.e.retention, 1, t.TempDir()),
		"an installed history is past the receipt boundary whatever root is named")
}

// A durable ACK-partition key the owner's set does not hold (frame "[]",
// no in-memory pin): the post-startup count is unavailable, never zero.
func TestQualD16AckLayoutPostStartupNoZeroOverDurableAck(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	got := n.e.retention.qualificationRetainedACKs(1)
	require.NotNil(t, got)
	require.Zero(t, *got.Scope.Count.Count)
	require.NoError(t, n.e.windowStore.writeJournal([]nativeJournalWrite{ext6ForeignAckPart(t)}, nil))
	require.Equal(t, []byte("[]"), n.frame())
	require.Empty(t, n.e.retention.entries)
	require.Nil(t, n.e.retention.qualificationRetainedACKs(1), "an ACK-partition record must never read as zero")
}

// The post-startup count reads the complete set the native history holds,
// above the frame size, and never a set the durable partitions disagree with.
func TestQualD16AckLayoutPostStartupCountsAboveFrame(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	require.NoError(t, n.e.retention.retainRegistrationAck(ext6Leg("a"), []drwa.RegistrationAckRecordSnapshot{ext6LargeMetaRecord(t)}))
	require.NoError(t, n.e.retention.retainRegistrationAck(ext6Leg("b"), ext6Nodes("moderate", 8, 1800)))
	raw, err := json.Marshal(n.e.retention.entries)
	require.NoError(t, err)
	require.Greater(t, len(raw), n.e.retention.maxBytes, "the holds exceed the 8 KiB frame")
	require.Equal(t, []byte("[]"), n.frame())

	got := n.e.retention.qualificationRetainedACKs(1)
	require.NotNil(t, got, "ACK holds above the frame size are counted, not dropped")
	require.Equal(t, uint64(2), *got.Scope.Count.Count)
	digest := sha256.Sum256(raw)
	require.Equal(t, hex.EncodeToString(digest[:]), *got.Snapshot.Hex)

	// The same count after a restart that reloads the set from the history.
	n, err = n.reopen()
	require.NoError(t, err)
	got = n.e.retention.qualificationRetainedACKs(1)
	require.NotNil(t, got)
	require.Equal(t, uint64(2), *got.Scope.Count.Count)

	// A durable ACK-partition key outside the owner's set: unavailable, never
	// a count that omits it.
	require.NoError(t, n.e.windowStore.writeJournal([]nativeJournalWrite{ext6ForeignAckPart(t)}, nil))
	require.Nil(t, n.e.retention.qualificationRetainedACKs(1))
}

// A durable ACK-partition value that differs from the owner's pin under the
// same key: unavailable.
func TestQualD16AckLayoutPostStartupRefusesDivergentDurableValue(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	require.NoError(t, n.e.retention.retainRegistrationAck(ext6Leg("a"), ext6Nodes("held", 1, 600)))
	got := n.e.retention.qualificationRetainedACKs(1)
	require.NotNil(t, got)
	require.Equal(t, uint64(1), *got.Scope.Count.Count)
	divergent := append([]finalityEvidencePin(nil), n.e.retention.entries...)
	require.Len(t, divergent, 1)
	divergent[0].Epoch++
	parts, err := nativeJournalParts(divergent)
	require.NoError(t, err)
	require.Len(t, parts, 1)
	for key, part := range parts {
		require.NoError(t, n.e.windowStore.writeJournal([]nativeJournalWrite{{key: []byte(key), value: part.value()}}, nil))
	}
	require.Nil(t, n.e.retention.qualificationRetainedACKs(1))
}

// An unreadable native history (closed) gives no count.
func TestQualD16AckLayoutPostStartupUnreadableHistory(t *testing.T) {
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	require.NotNil(t, n.e.retention.qualificationRetainedACKs(1))
	require.NoError(t, n.e.windowStore.Close())
	require.Nil(t, n.e.retention.qualificationRetainedACKs(1))
}
