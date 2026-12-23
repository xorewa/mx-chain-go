package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The first funded root gas phase also creates the aggregate gas ledger. The
// phase record alone may fit the retained capacity while the record plus the
// new ledger does not: then nothing is written. A store fault at any read of
// the next phase's advance keeps the node-local class, and the same advance
// then succeeds.
func TestC18R58RootGasPhaseLedgerCapacityAndAdvanceReadClass(t *testing.T) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	writer, boundary := x54RootWriter(t, meta.store, source)
	require.NoError(t, writer.WriteInitial())
	_, _, err := boundary.Commit()
	require.NoError(t, err)
	writer, boundary = x54RootWriter(t, meta.store, source)
	quote := &x43R5Quote{value: RootGasQuote{PriceIdentity: bytes.Repeat([]byte{0x19}, common.HashSize)}}
	for i := range quote.value.Phases {
		quote.value.Phases[i] = RootGasPhaseQuote{Source: 1000, Destination: 40, Success: 20, Refund: 20, Completion: 40}
	}
	quote.value.Phases[4] = RootGasPhaseQuote{Source: 1000}
	owner, err := NewRootGasPhaseOwner(writer, quote, &x43R5Emitter{}, 4096)
	require.NoError(t, err)
	start := x43R5GasInput(source.selected, RootGasStartFunctionName, nil, 1300, 0x42)

	b, err := writer.selected()
	require.NoError(t, err)
	s := RootGasPhaseState{PriceIdentity: bytes.Clone(quote.value.PriceIdentity), Phases: quote.value.Phases, Paid: 1}
	s.Payers[0], s.Originals[0] = bytes.Clone(start.CallerAddr), bytes.Clone(start.CurrentTxHash)
	record, err := owner.encode(b, s)
	require.NoError(t, err)
	owner.maxBytes = uint64(len(record))
	before, journal := qualSP224State(t, meta.store)
	out, remaining, err := owner.Drive(start, 1300)
	require.ErrorIs(t, err, ErrRootEffectivity)
	require.ErrorIs(t, err, ErrCarrierFunding)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), "a capacity refusal is decided by committed state")
	require.Nil(t, out)
	require.Zero(t, remaining)
	after, afterJournal := qualSP224State(t, meta.store)
	require.Equal(t, before, after, "neither the phase record nor the ledger is written")
	require.Equal(t, journal, afterJournal)

	owner.maxBytes = 4096
	out, remaining, err = owner.Drive(start, 1300)
	require.NoError(t, err)
	require.Zero(t, remaining)
	require.Len(t, out.OutputAccounts, len(source.selected.Shards))
	_, _, err = boundary.Commit()
	require.NoError(t, err)

	writer, _ = x54RootWriter(t, meta.store, source)
	owner, err = NewRootGasPhaseOwner(writer, quote, &x43R5Emitter{}, 4096)
	require.NoError(t, err)
	b, err = writer.selected()
	require.NoError(t, err)
	source.completed[RootFenceDisseminating] = RootPhaseReceipt{Phase: RootFenceDisseminating,
		TransitionID: bytes.Clone(source.selected.TransitionID), Lineage: b.old.ref.lineage, Old: b.old.ref.version,
		Target: b.target.ref.version, Binding: bytes.Clone(source.selected.PhaseBindings[0]),
		Shards: append([]uint32(nil), source.selected.Shards...), Commitment: r04TestDigest("SYNTHETIC complete C18 receipt")}
	advance := x43R5GasInput(source.selected, RootGasAdvanceFunctionName, []byte{0}, 1300, 0x43)
	reads := qualR57FaultUntilSuccess(t, meta.store, func() error {
		var e error
		out, remaining, e = owner.Drive(advance, 1300)
		return e
	}, "root gas phase advance")
	require.Greater(t, reads, 0)
	require.Zero(t, remaining)
	require.NotNil(t, out)
	retained, err := owner.Read(source.selected)
	require.NoError(t, err)
	require.Equal(t, uint8(2), retained.Paid)
	require.Equal(t, advance.CallerAddr, retained.Payers[1])
	require.Equal(t, advance.CurrentTxHash, retained.Originals[1])
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// A store fault at any read of a canonical ACK credit (selection, history,
// prior credits, preflight of the retained set, and the write's own
// re-reads) keeps the node-local class and writes nothing; the same credit
// then succeeds, and its exact repeat is a no-op.
func TestC18R58RootAckCreditEveryReadKeepsNodeLocal(t *testing.T) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	selected, _, err := x54Q03Selected(x54Q03PacketBytes(t), RootDrwaAuthAdmin)
	require.NoError(t, err)
	x54TestOnlyAssignCreditKeys(&selected)
	base := &x54TestOnlyRootSource{selected: selected, initial: true, start: true, terminal: true}
	base.selected.Bounds.proofBytes = 1 << 20 // TEST-ONLY measurement ceiling, as in x54RunRootCanonicalCreditWithKeys.
	host := sp223New(t, sp223Ample())
	newOwner := func() (*RootNativeWriter, *RollbackContainment, *RootNativeAckCredit) {
		source, e := NewRootCanonicalAckSource(base)
		require.NoError(t, e)
		writer, boundary := x54RootWriter(t, meta.store, source)
		credit, e := NewRootNativeAckCredit(writer, host.host)
		require.NoError(t, e)
		return writer, boundary, credit
	}
	writer, boundary, _ := newOwner()
	require.NoError(t, writer.WriteInitial())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	writer, boundary, _ = newOwner()
	require.NoError(t, writer.Start())
	_, _, err = boundary.Commit()
	require.NoError(t, err)

	phase, shard := RootFenceDisseminating, uint32(0)
	writer, boundary, credit := newOwner()
	ack, _ := x54RootCanonicalAck(t, base.selected, phase, shard)
	host.enter(ack)
	ackKey, _, err := convergenceAckItem(writer.codec, base.selected.PhaseBindings[0], shard)
	require.NoError(t, err)
	ackProof := x54RootItemEvidence(t, ack, ackKey)
	markerProof := x54RootItemEvidence(t, ack, base.selected.Keys.History)
	var stateProofs [][]byte
	for _, key := range [][]byte{base.selected.Keys.OldVersion, base.selected.Keys.OldIdentity, base.selected.Keys.Current, base.selected.Keys.Fence} {
		stateProofs = append(stateProofs, x54RootItemEvidence(t, ack, key))
	}
	creditKey := base.selected.CreditKeys[0]
	require.Empty(t, qualRegistryValue(t, meta.store, string(creditKey)))
	before, journal := qualSP224State(t, meta.store)

	fault, restore := sp238Faulted(meta.store, r57Missing())
	positions := 0
	for n := 1; ; n++ {
		fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, n, 0
		err = credit.Credit(phase, shard, ackProof, markerProof, stateProofs...)
		if fault.reads < n {
			require.NoError(t, err, "healthy after %d faulted reads", n-1)
			break
		}
		requireR57NodeLocal(t, err, "root ACK credit fault at read %d", n)
		positions++
		restore()
		after, afterJournal := qualSP224State(t, meta.store)
		require.Equal(t, before, after, "fault at read %d writes nothing", n)
		require.Equal(t, journal, afterJournal)
		fault, restore = sp238Faulted(meta.store, r57Missing())
	}
	restore()
	require.Greater(t, positions, 3, "the credit reads selection, history, prior credits and the retained set")
	require.NotEmpty(t, qualRegistryValue(t, meta.store, string(creditKey)), "the healthy credit is written")
	_, _, err = boundary.Commit()
	require.NoError(t, err)

	_, _, credit = newOwner()
	require.NoError(t, credit.Credit(phase, shard, ackProof, markerProof, stateProofs...), "exact final duplicate")
	require.Zero(t, meta.store.JournalLen())
}
