package drwa

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The pinned direct presentation is a genuine native reader/writer measurement
// with the admitted Q03 geometry, not a full price selection.
func TestC8R6Q03PinnedLateAckR2Measured(t *testing.T) {
	schedule, err := common.LoadGasScheduleConfig(filepath.Join("..", "..", "cmd", "node", "config", "gasSchedules", "gasScheduleV9.toml"))
	require.NoError(t, err)
	units := func(work sp238Work) uint64 {
		return uint64(work.Writes)*schedule[common.BuiltInCost]["SaveKeyValue"] +
			uint64(work.WrittenBytes)*(schedule[common.BaseOperationCost]["PersistPerByte"]+schedule[common.BaseOperationCost]["StorePerByte"]) +
			uint64(work.Reads)*schedule[common.BuiltInCost]["TrieLoadPerNode"] +
			uint64(work.ReadBytes)*schedule[common.BaseOperationCost]["DataCopyPerByte"]
	}
	seen := make(map[RootLineage]sp238Work)
	var maximum uint64
	for repeat := 0; repeat < 3; repeat++ {
		for _, lineage := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
			meta := newSP222Node(t, core.MetachainShardId, true)
			selected, _, e := x54Q03Selected(x54Q03PacketBytes(t), lineage)
			require.NoError(t, e)
			x54TestOnlyAssignCreditKeys(&selected)
			selected.Bounds.proofBytes = 1 << 20 // TEST-ONLY proof ceiling, not a tariff.
			base := &x54TestOnlyRootSource{selected: selected, initial: true, start: true, terminal: true}
			host := sp223New(t, sp223Ample())
			quote := &x43R5Quote{value: RootGasQuote{PriceIdentity: bytes.Repeat([]byte{0x19}, common.HashSize)}}
			for i := range quote.value.Phases {
				quote.value.Phases[i] = RootGasPhaseQuote{Source: 1000, Destination: 40, Success: 20, Refund: 20, Completion: 40}
			}
			quote.value.Phases[4] = RootGasPhaseQuote{Source: 1000}
			retry := &x43R6RetrySource{budget: RootGasRetryBudget{Source: 500, AckSource: 200},
				identity: bytes.Repeat([]byte{0x19}, common.HashSize), transition: bytes.Clone(selected.TransitionID)}
			newMeta := func() (*RootNativeWriter, *RollbackContainment, *RootNativeAckCredit, *RootGasPhaseOwner) {
				source, makeErr := NewRootCanonicalAckSource(base)
				require.NoError(t, makeErr)
				writer, boundary := x54RootWriter(t, meta.store, source)
				credit, makeErr := NewRootNativeAckCredit(writer, host.host)
				require.NoError(t, makeErr)
				gas, makeErr := NewRootGasPhaseOwner(writer, quote, NewRootNativePhaseEmitter(), 4096)
				require.NoError(t, makeErr)
				require.NoError(t, gas.BindRetrySource(retry))
				return writer, boundary, credit, gas
			}
			writer, boundary, _, _ := newMeta()
			require.NoError(t, writer.WriteInitial())
			_, _, e = boundary.Commit()
			require.NoError(t, e)
			_, boundary, _, gas := newMeta()
			_, _, e = gas.Drive(x43R5GasInput(selected, RootGasStartFunctionName, nil, 1300, 0x42), 1300)
			require.NoError(t, e)
			_, _, e = boundary.Commit()
			require.NoError(t, e)
			writer, boundary, credit, _ := newMeta()
			evidence := &x43RootAckEvidence{bundles: make([]RootAckEvidence, 3)}
			acks := make([]*sp223Ack, 3)
			for shard := uint32(0); shard < 3; shard++ {
				ack, _ := x54RootCanonicalAck(t, selected, RootFenceDisseminating, shard)
				acks[shard] = ack
				key, _, makeErr := convergenceAckItem(writer.codec, selected.PhaseBindings[0], shard)
				require.NoError(t, makeErr)
				bundle := RootAckEvidence{Ack: x54RootItemEvidence(t, ack, key),
					Marker: x54RootItemEvidence(t, ack, selected.Keys.History)}
				for _, stateKey := range [][]byte{selected.Keys.OldVersion, selected.Keys.OldIdentity,
					selected.Keys.Current, selected.Keys.Fence} {
					bundle.State = append(bundle.State, x54RootItemEvidence(t, ack, stateKey))
				}
				evidence.bundles[shard] = bundle
			}
			evidence.activate = func(shard uint32) { host.enter(acks[shard]) }
			paid, makeErr := NewRootPaidAckCarrier(writer, credit, evidence,
				&x43RootAckPrices{price: CarrierPrice{Source: 1}})
			require.NoError(t, makeErr)
			quote.value.PriceIdentity = bytes.Repeat([]byte{0x20}, common.HashSize)
			presentation := x43R5GasInput(selected, RootAckCreditFunctionName, []byte{byte(RootFenceDisseminating)}, 200, 0x63)
			meter, restore := sp238AdminMeter(meta.store)
			work := meter.measure(t, func() error { _, _, driveErr := paid.Drive(presentation, 200); return driveErr })
			restore()
			if repeat == 0 {
				seen[lineage] = work
			} else {
				require.Equal(t, seen[lineage], work, "Q03 pinned presentation must reproduce")
			}
			cost := units(work)
			maximum = max(maximum, cost)
			t.Logf("X43_R2_C8_LATE_ACK repeat=%d lineage=%d writes=%d written_bytes=%d reads=%d read_bytes=%d storage_units=%d",
				repeat+1, lineage, work.Writes, work.WrittenBytes, work.Reads, work.ReadBytes, cost)
			_, _, e = boundary.Commit()
			require.NoError(t, e)
			_, e = credit.ReadCompletedPhase(selected, RootFenceDisseminating)
			require.NoError(t, e)
		}
	}
	require.NotZero(t, maximum)
	t.Logf("X43_R2_C8_LATE_ACK_MAX storage_units=%d", maximum)
}
