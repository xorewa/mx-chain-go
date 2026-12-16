package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only. The C8 writer and ACK source are native; the
// canonical header/proof oracle and selected root material are test inputs.
func TestQualX71C8CreditRefusesInactiveCanonicalR1Source(t *testing.T) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	selected, _ := x54TestOnlyRootSelection(t)
	x54TestOnlyAssignCreditKeys(&selected.selected)
	selected.selected.Bounds.proofBytes = 1 << 20 // TEST-ONLY proof ceiling.
	source, err := NewRootCanonicalAckSource(selected)
	require.NoError(t, err)
	writer, boundary := x54RootWriter(t, meta.store, source)
	require.NoError(t, writer.WriteInitial())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	writer, boundary = x54RootWriter(t, meta.store, source)
	require.NoError(t, writer.Start())
	_, _, err = boundary.Commit()
	require.NoError(t, err)

	const phase = RootFenceDisseminating
	writer, _ = x54RootWriter(t, meta.store, source)
	ack, _ := x54RootCanonicalAck(t, selected.selected, phase, 0)
	host := x71ActivationLinkedHost(t, ack.f)
	credit, err := NewRootNativeAckCredit(writer, host)
	require.NoError(t, err)
	ackKey, _, err := convergenceAckItem(writer.codec, selected.selected.PhaseBindings[0], 0)
	require.NoError(t, err)
	ackProof := x54RootItemEvidence(t, ack, ackKey)
	ack.f.reader.activation = func(uint32, uint64) error { return nil }
	_, _, err = host.ReadFinalItem(0, ackKey, ackProof)
	require.NoError(t, err, "the linked C8 proof must be valid before activation refusal")
	markerProof := x54RootItemEvidence(t, ack, selected.selected.Keys.History)
	stateProofs := [][]byte{
		x54RootItemEvidence(t, ack, selected.selected.Keys.OldVersion),
		x54RootItemEvidence(t, ack, selected.selected.Keys.OldIdentity),
		x54RootItemEvidence(t, ack, selected.selected.Keys.Current),
		x54RootItemEvidence(t, ack, selected.selected.Keys.Fence),
	}
	denied := errors.New("C8 source activation refused")
	sourceHeader, err := ack.f.reader.header(ack.f.w.Account.ExecutedHeader, 0)
	require.NoError(t, err)
	sourceCalls := 0
	ack.f.reader.activation = func(epoch uint32, round uint64) error {
		if epoch == sourceHeader.GetEpoch() && round == sourceHeader.GetRound() {
			sourceCalls++
			return denied
		}
		return nil
	}
	before, journal := qualSP224State(t, meta.store)
	err = credit.Credit(phase, 0, ackProof, markerProof, stateProofs...)
	require.ErrorIs(t, err, ErrRootEffectivity)
	require.Positive(t, sourceCalls, "C8 credit must reach the shared R1 activation gate")
	after, afterJournal := qualSP224State(t, meta.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)

	// The same joined native C8 call succeeds when the selected era is active.
	ack.f.reader.activation = func(uint32, uint64) error { return nil }
	require.NoError(t, credit.Credit(phase, 0, ackProof, markerProof, stateProofs...))
}
