package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

type x58RootLedgerRead struct {
	state.UserAccountHandler
	raw []byte
	err error
}

type x58RootCreditRead struct {
	state.DataTrieTracker
	raw []byte
	err error
}

func (a *x58RootCreditRead) RetrieveValue([]byte) ([]byte, uint32, error) {
	return a.raw, 0, a.err
}

// SYNTHETIC — a completed phase credit is valid only when the retained
// bitmap, per-shard origins and committed digest agree at the same read.
func TestX58R50RootCommittedCreditRefusesIncompleteAndConflicting(t *testing.T) {
	node := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	x54TestOnlyAssignCreditKeys(&source.selected)
	writer, _ := x54RootWriter(t, node.store, source)
	b, err := writer.selected()
	require.NoError(t, err)
	read := rootNativeCommittedObservation{selected: b.selected, selection: b.selection,
		phase: RootFenceTargetReadiness, progress: &RootTransitionProgress{}}
	require.NotZero(t, len(b.selected.Shards)%8)
	bitmap := make([]byte, (len(b.selected.Shards)+7)/8)
	fields := [][]byte{writer.codec.hasher.Compute(string(b.selection)), b.selected.PhaseBindings[0], bitmap}
	for shard := range b.selected.Shards {
		fields = append(fields, writer.codec.hasher.Compute(fmt.Sprintf("TEST-ONLY/ack/shard/%d", shard)))
	}
	for i := range b.selected.Shards {
		bitmap[i/8] |= 1 << uint(i%8)
	}
	correctBitmap := bytes.Clone(bitmap)
	raw, err := writer.codec.frameBatch(true, fields...)
	require.NoError(t, err)
	read.commitments[0] = writer.codec.hasher.Compute(string(raw))
	tracker := &x58RootCreditRead{raw: raw}
	require.NoError(t, rootNativeVerifyCompletedCredits(writer.codec, tracker, read))
	missingKey := read
	missingKey.selected.CreditKeys[0] = nil
	require.ErrorIs(t, rootNativeVerifyCompletedCredits(writer.codec, tracker, missingKey), ErrRootEffectivity)
	tracker.raw = nil
	require.ErrorIs(t, rootNativeVerifyCompletedCredits(writer.codec, tracker, read), ErrRootEffectivity)
	tracker.raw = []byte("noncanonical credit")
	require.ErrorIs(t, rootNativeVerifyCompletedCredits(writer.codec, tracker, read), ErrRootEffectivity)
	fields[2][0] = 0
	tracker.raw, err = writer.codec.frameBatch(true, fields...)
	require.NoError(t, err)
	broken := read
	broken.commitments[0] = writer.codec.hasher.Compute(string(tracker.raw))
	require.ErrorIs(t, rootNativeVerifyCompletedCredits(writer.codec, tracker, broken), ErrRootEffectivity)
	fields[2] = bytes.Clone(correctBitmap)
	fields[2][len(fields[2])-1] |= 0x80
	tracker.raw, err = writer.codec.frameBatch(true, fields...)
	require.NoError(t, err)
	broken.commitments[0] = writer.codec.hasher.Compute(string(tracker.raw))
	require.ErrorIs(t, rootNativeVerifyCompletedCredits(writer.codec, tracker, broken), ErrRootEffectivity)
}

func (a *x58RootLedgerRead) RetrieveValue([]byte) ([]byte, uint32, error) {
	return a.raw, 0, a.err
}

func TestX58R50RootGasLedgerRefusesUnreadableAndZeroCount(t *testing.T) {
	codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	owner := &RootGasPhaseOwner{writer: &RootNativeWriter{codec: codec}, maxBytes: 4096}
	_, _, err := owner.readLedger(&x58RootLedgerRead{err: errors.New("synthetic ledger unavailable")})
	require.ErrorIs(t, err, ErrCarrierFunding)
	raw, err := codec.frameBatch(true, []byte(rootGasPhaseTag),
		binary.BigEndian.AppendUint32(nil, 0), binary.BigEndian.AppendUint64(nil, 100))
	require.NoError(t, err)
	_, _, err = owner.readLedger(&x58RootLedgerRead{raw: raw})
	require.ErrorIs(t, err, ErrCarrierFunding, "a canonical frame with no retained phases cannot be a gas ledger")
}
