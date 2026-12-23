package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// The paid flag, rather than the bytes in the reserved slot, says whether an
// envelope hash is present. An all-zero hash must survive a native restart.
func TestY07PaidZeroEnvelopeHashPersistsAcrossRestart(t *testing.T) {
	w := sp279Default(t)
	receipt := sp280Initial(w)
	receipt.TerminalSlotReserved = true
	require.NoError(t, sp280Write(t, w, receipt), "the pending receipt reserves the result slot")
	receipt.SourceFeeKnown = true
	receipt.EnvelopeHash = make([]byte, w.hasher.Size())
	require.NoError(t, sp280Write(t, w, receipt))
	w.restart()
	writer, _ := sp280Receipt(t, w)
	got, err := writer.readLocal(receipt.OriginalHash)
	require.NoError(t, err)
	require.True(t, got.SourceFeeKnown && got.TerminalSlotReserved)
	require.Equal(t, receipt.EnvelopeHash, got.EnvelopeHash)
	require.Len(t, got.EnvelopeHash, w.hasher.Size())
	root := w.root()
	require.NoError(t, sp280Write(t, w, receipt), "an exact replay is a no-op")
	require.Equal(t, root, w.root())
	changed := receipt
	changed.EnvelopeHash = bytes.Clone(receipt.EnvelopeHash)
	changed.EnvelopeHash[0] = 1
	w.unchanged("changed paid result after restart", ErrSourceReceiptInvalid,
		func() error { return sp280Write(t, w, changed) })
}

// ReadCanonicalSourceReceipt is the authenticated cross-shard consumer of the
// persisted source receipt. Build its native Batch bytes independently of the
// writer so the fixture checks the bytes this consumer actually reads.
func TestY07PaidZeroEnvelopeHashCanonicalRead(t *testing.T) {
	w := sp232New(t)
	shard := w.shards[1]
	original := w.hash("paid zero result")
	key := append([]byte(sourceReceiptPrefix), original...)
	payer := bytes.Repeat([]byte{2}, 32)
	coords := []byte{0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0, 19,
		0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 21}
	coords = append(coords, make([]byte, 24+2*len(original))...)
	raw := qualRecordFrame([]byte(sourceReceiptTag), original, payer, make([]byte, 32),
		make([]byte, 16), []byte{byte(SourceReceiptPending), 8 | 32}, coords)
	qualRecordPut(t, shard.store, key, raw)
	shard.settle()
	w.meta.block.hash, w.meta.block.header = shard.f.bHash, shard.f.w.Consumer
	evidence := sp223Evidence(t, shard.witness(key))
	canonical, err := w.meta.host.ReadCanonicalSourceReceipt(1, original, evidence)
	require.NoError(t, err)
	got, origin, _ := canonical.Snapshot()
	require.True(t, got.SourceFeeKnown && got.TerminalSlotReserved)
	require.Len(t, got.EnvelopeHash, len(original))
	require.Equal(t, make([]byte, len(original)), got.EnvelopeHash)
	require.NotEmpty(t, origin)
	got.EnvelopeHash[0] = 1
	again, _, _ := canonical.Snapshot()
	require.Equal(t, make([]byte, len(original)), again.EnvelopeHash, "the canonical snapshot is detached")
}
