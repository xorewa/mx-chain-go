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
	type observation struct {
		work sp238Work
		trie x70BA024TrieWork
		hash x70BA024HashWork
	}
	seen := make(map[RootLineage]observation)
	var maximum uint64
	for repeat := 0; repeat < 3; repeat++ {
		for _, lineage := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
			meta := newSP222Node(t, core.MetachainShardId, true)
			selected, _, e := x54Q03Selected(x54Q03PacketBytes(t), lineage)
			require.NoError(t, e)
			selected.CreditKeys, e = x43BA023SelectKeys(x43BA023ReadPacket(t), selected)
			require.NoError(t, e)
			selected.Bounds.proofBytes = 1 << 20 // TEST-ONLY proof ceiling, not a tariff.
			base := &x54TestOnlyRootSource{selected: selected, initial: true, start: true, terminal: true}
			committedSource := &x70BA024CommittedSource{x54TestOnlyNativeAckSource: &x54TestOnlyNativeAckSource{
				x54TestOnlyRootSource: base, meta: meta.store}}
			hashWork := &x70BA024HashWork{}
			host := sp223New(t, sp223Ample())
			quote := &x43R5Quote{value: RootGasQuote{PriceIdentity: bytes.Repeat([]byte{0x19}, common.HashSize)}}
			for i := range quote.value.Phases {
				quote.value.Phases[i] = RootGasPhaseQuote{Source: 160_000_000, Destination: 25_000_000,
					Success: 60_000_000, Refund: 45_000_000, Completion: 40_000_000}
			}
			quote.value.Phases[4] = RootGasPhaseQuote{Source: 220_000_000}
			retry := &x43R6RetrySource{budget: RootGasRetryBudget{Source: 90_000_000, AckSource: 200_000_000},
				identity: bytes.Repeat([]byte{0x19}, common.HashSize), transition: bytes.Clone(selected.TransitionID)}
			newMeta := func() (*RootNativeWriter, *RollbackContainment, *RootNativeAckCredit, *RootGasPhaseOwner) {
				source, makeErr := NewRootCanonicalAckSource(committedSource)
				require.NoError(t, makeErr)
				writer, boundary := x54RootWriter(t, meta.store, source)
				writer.codec.hasher = &x70BA024Hasher{Hasher: writer.codec.hasher, work: hashWork}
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
			bind := func() {
				history, context := x54CommittedRootAtTip(t, meta, selected.Keys.History)
				history.prior.codec.hasher = &x70BA024Hasher{Hasher: history.prior.codec.hasher, work: hashWork}
				header, bindErr := history.time.EvaluatedHeaderTimeContext()
				require.NoError(t, bindErr)
				authenticated, bindErr := NewRootNativeAuthenticatedSource(history.prior, header, history)
				require.NoError(t, bindErr)
				committedSource.authenticated, committedSource.history, committedSource.context = authenticated, history, context
			}
			bind()
			_, boundary, _, gas := newMeta()
			_, refund, e := gas.Drive(x43R5GasInput(selected, RootGasStartFunctionName, nil, 560_000_000, 0x42), 560_000_000)
			require.NoError(t, e)
			require.Equal(t, uint64(25_000_000), refund)
			_, _, e = boundary.Commit()
			require.NoError(t, e)
			bind()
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
			presentation := x43R5GasInput(selected, RootAckCreditFunctionName, []byte{byte(RootFenceDisseminating)}, 225_000_000, 0x63)
			beforeRoot, rootErr := meta.store.RootHash()
			require.NoError(t, rootErr)
			beforeJournal := meta.store.JournalLen()
			_, _, e = paid.Drive(x43R5GasInput(selected, RootAckCreditFunctionName,
				[]byte{byte(RootFenceDisseminating)}, 199_999_999, 0x63), 199_999_999)
			require.ErrorIs(t, e, ErrCarrierUnderfunded)
			afterRoot, rootErr := meta.store.RootHash()
			require.NoError(t, rootErr)
			require.Equal(t, beforeRoot, afterRoot)
			require.Equal(t, beforeJournal, meta.store.JournalLen())
			meter, trie, restore := x70BA024Meter(t, meta.store)
			*hashWork = x70BA024HashWork{}
			work, trieWork := x70BA024Measure(t, meter, trie, func() error {
				_, refund, driveErr := paid.Drive(presentation, 225_000_000)
				require.Equal(t, uint64(25_000_000), refund)
				return driveErr
			})
			hashCount := *hashWork
			restore()
			observed := observation{work: work, trie: trieWork, hash: hashCount}
			if repeat == 0 {
				seen[lineage] = observed
			} else {
				require.Equal(t, seen[lineage], observed, "Q03 pinned presentation must reproduce")
			}
			cost := units(work) + uint64(trieWork.reads)*schedule[common.BuiltInCost]["TrieLoadPerNode"] +
				uint64(trieWork.bytes)*schedule[common.BaseOperationCost]["DataCopyPerByte"]
			maximum = max(maximum, cost)
			t.Logf("X70_R2_C8_LATE_ACK repeat=%d lineage=%d writes=%d written_bytes=%d reads=%d read_bytes=%d trie_node_reads=%d trie_node_bytes=%d native_hash_calls=%d native_hash_bytes=%d storage_units=%d",
				repeat+1, lineage, work.Writes, work.WrittenBytes, work.Reads, work.ReadBytes,
				trieWork.reads, trieWork.bytes, hashCount.calls, hashCount.bytes, cost)
			t.Logf("X70_BA024_LATE_ACK_MODEL lineage=%d model_prebalance=%d gas_price=%d prebook_gas=%d native_fee_gas=%d refund_gas=%d model_postbalance=%d",
				lineage, uint64(5_000_000_000_000_000_000), uint64(1_000_000_000), uint64(225_000_000),
				uint64(200_000_000), uint64(25_000_000), uint64(4_800_000_000_000_000_000))
			_, _, e = boundary.Commit()
			require.NoError(t, e)
			_, e = credit.ReadCompletedPhase(selected, RootFenceDisseminating)
			require.NoError(t, e)
		}
	}
	require.NotZero(t, maximum)
	require.LessOrEqual(t, maximum, uint64(200_000_000))
	t.Logf("X70_R2_C8_LATE_ACK_MAX storage_units=%d", maximum)
}
