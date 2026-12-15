package drwa

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The Q03 inputs are the admitted synthetic topology. Price numbers below
// only let this native route execute; the logged work, not these numbers, is
// the R2 observation. This is no full tariff or positive P7 admission.
func TestC8R6Q03NativePhaseRouteR2Measured(t *testing.T) {
	schedule, err := common.LoadGasScheduleConfig(filepath.Join("..", "..", "cmd", "node", "config", "gasSchedules", "gasScheduleV9.toml"))
	require.NoError(t, err)
	units := func(work sp238Work) uint64 {
		return uint64(work.Writes)*schedule[common.BuiltInCost]["SaveKeyValue"] +
			uint64(work.WrittenBytes)*(schedule[common.BaseOperationCost]["PersistPerByte"]+schedule[common.BaseOperationCost]["StorePerByte"]) +
			uint64(work.Reads)*schedule[common.BuiltInCost]["TrieLoadPerNode"] +
			uint64(work.ReadBytes)*schedule[common.BaseOperationCost]["DataCopyPerByte"]
	}
	type key struct {
		lineage RootLineage
		phase   RootFencePhase
		kind    byte
		shard   uint32
	}
	seen := make(map[key]sp238Work)
	var maxSource, maxReplica, maxCallback, maxRetry, maxRefund, maxTerminal uint64
	for repeat := 0; repeat < 3; repeat++ {
		for _, lineage := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
			meta := newSP222Node(t, core.MetachainShardId, true)
			selected, _, e := x54Q03Selected(x54Q03PacketBytes(t), lineage)
			require.NoError(t, e)
			x54TestOnlyAssignCreditKeys(&selected)
			selected.Bounds.proofBytes = 1 << 20 // TEST-ONLY ceiling, not an R2 selection.
			base := &x54TestOnlyRootSource{selected: selected, initial: true, start: true, terminal: true}
			auth := &x54TestOnlyNativeAckSource{x54TestOnlyRootSource: base, meta: meta.store}
			for shard := range auth.shards {
				auth.shards[shard] = newSP222Node(t, uint32(shard), true).store
			}
			host := sp223New(t, sp223Ample())
			quote := &x43R5Quote{value: RootGasQuote{PriceIdentity: bytes.Repeat([]byte{0x19}, common.HashSize)}}
			for i := range quote.value.Phases {
				quote.value.Phases[i] = RootGasPhaseQuote{Source: 1000, Destination: 40, Success: 20, Refund: 20, Completion: 40}
			}
			quote.value.Phases[4] = RootGasPhaseQuote{Source: 1000}
			retry := &x43R6RetrySource{budget: RootGasRetryBudget{Source: 500, AckSource: 200},
				identity: bytes.Repeat([]byte{0x19}, common.HashSize), transition: bytes.Clone(selected.TransitionID)}
			newMeta := func() (*RootNativeWriter, *RollbackContainment, *RootNativeAckCredit, *RootGasPhaseOwner) {
				source, makeErr := NewRootCanonicalAckSource(auth)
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
			for shard := range auth.shards {
				replica, owned := x54ReplicaWriter(t, auth.shards[shard], auth, uint32(shard))
				require.NoError(t, replica.WriteInitial())
				_, _, e = owned.Commit()
				require.NoError(t, e)
			}
			record := func(k key, work sp238Work) {
				if repeat == 0 {
					seen[k] = work
				} else {
					require.Equal(t, seen[k], work, "Q03 native work must reproduce")
				}
				cost := units(work)
				switch k.kind {
				case 'S':
					maxSource = max(maxSource, cost)
				case 'D':
					maxReplica = max(maxReplica, cost)
				case 'A':
					maxCallback = max(maxCallback, cost)
				case 'R':
					maxRetry = max(maxRetry, cost)
				case 'F':
					maxRefund = max(maxRefund, cost)
				case 'T':
					maxTerminal = max(maxTerminal, cost)
				}
				t.Logf("X43_R2_C8_ROUTE repeat=%d lineage=%d phase=%d kind=%c shard=%d writes=%d written_bytes=%d reads=%d read_bytes=%d storage_units=%d",
					repeat+1, k.lineage, k.phase, k.kind, k.shard, work.Writes, work.WrittenBytes, work.Reads, work.ReadBytes, cost)
			}
			for index := uint8(0); index < 4; index++ {
				phase := RootFencePhase(uint8(RootFenceDisseminating) + index)
				original := bytes.Repeat([]byte{byte(0x42 + index)}, common.HashSize)
				writer, boundary, _, gas := newMeta()
				meter, restore := sp238AdminMeter(meta.store)
				sourceWork := meter.measure(t, func() error {
					function, prior := RootGasStartFunctionName, []byte(nil)
					if index != 0 {
						function, prior = RootGasAdvanceFunctionName, []byte{index - 1}
					}
					input := x43R5GasInput(base.selected, function, prior, 1300, byte(0x42+index))
					_, _, driveErr := gas.Drive(input, 1300)
					return driveErr
				})
				restore()
				record(key{lineage, phase, 'S', 0}, sourceWork)
				_, _, e = boundary.Commit()
				require.NoError(t, e)
				_ = writer
				_, _, _, retryGas := newMeta()
				retryInput := x43R5GasInput(base.selected, RootGasRetryFunctionName, []byte{byte(phase)}, 600, byte(0x51+index))
				retryInput.Arguments = append(retryInput.Arguments, binary.BigEndian.AppendUint32(nil, 2))
				meter, restore = sp238AdminMeter(meta.store)
				retryWork := meter.measure(t, func() error { _, _, driveErr := retryGas.Drive(retryInput, 600); return driveErr })
				restore()
				record(key{lineage, phase, 'R', 2}, retryWork)
				evidence := &x43RootAckEvidence{bundles: make([]RootAckEvidence, 3)}
				acks := make([]*sp223Ack, 3)
				for shard := uint32(0); shard < 3; shard++ {
					source := &x43R6PaidReplicaSource{auth, original,
						bytes.Repeat([]byte{byte(0x61 + shard)}, common.HashSize),
						bytes.Repeat([]byte{0x31}, len(core.ESDTSCAddress)), quote.value.Phases[index], phase}
					replica, owned := x54ReplicaWriter(t, auth.shards[shard], source, shard)
					carrier, makeErr := NewRootNativeReplicaCarrier(replica)
					require.NoError(t, makeErr)
					input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
						CallType: vmData.AsynchronousCall, CallerAddr: bytes.Clone(core.ESDTSCAddress),
						CallValue: big.NewInt(0), GasProvided: 100,
						OriginalCallerAddr: bytes.Clone(source.payer), OriginalTxHash: bytes.Clone(original),
						CurrentTxHash: bytes.Repeat([]byte{byte(0x61 + shard)}, common.HashSize),
						AsyncArguments: &vmcommon.AsyncArguments{CallID: bytes.Clone(selected.TransitionID),
							CallerCallID: binary.BigEndian.AppendUint32([]byte{byte(phase)}, shard)},
						Arguments: [][]byte{bytes.Clone(selected.TransitionID), {byte(phase)}, binary.BigEndian.AppendUint32(nil, shard)}},
						RecipientAddr: registryDeltaSystemAddress(shard), Function: RootNativeReplicaFunctionName}
					meter, restore = sp238AdminMeter(auth.shards[shard])
					destWork := meter.measure(t, func() error { _, _, driveErr := carrier.Drive(input, 100); return driveErr })
					restore()
					record(key{lineage, phase, 'D', shard}, destWork)
					_, _, e = owned.Commit()
					require.NoError(t, e)
					ack, _ := x54RootCanonicalAck(t, selected, phase, shard)
					acks[shard] = ack
					metawriter, _, _, _ := newMeta()
					ackKey, _, makeErr := convergenceAckItem(metawriter.codec, selected.PhaseBindings[index], shard)
					require.NoError(t, makeErr)
					bundle := RootAckEvidence{Ack: x54RootItemEvidence(t, ack, ackKey),
						Marker: x54RootItemEvidence(t, ack, selected.Keys.History)}
					stateKeys := [][]byte{selected.Keys.OldVersion, selected.Keys.OldIdentity, selected.Keys.Current, selected.Keys.Fence}
					if phase >= RootFenceTargetReadiness {
						stateKeys = append(stateKeys, selected.Keys.TargetVersion, selected.Keys.TargetIdentity)
					}
					for _, stateKey := range stateKeys {
						bundle.State = append(bundle.State, x54RootItemEvidence(t, ack, stateKey))
					}
					evidence.bundles[shard] = bundle
				}
				evidence.activate = func(shard uint32) { host.enter(acks[shard]) }
				for shard := uint32(0); shard < 3; shard++ {
					_, boundary, credit, gas := newMeta()
					outcome, makeErr := NewRootGasPhaseAckOutcome(gas, credit, evidence)
					require.NoError(t, makeErr)
					input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
						CallType: vmData.AsynchronousCallBack, CallerAddr: registryDeltaSystemAddress(shard),
						CallValue: big.NewInt(0), GasProvided: 60,
						OriginalCallerAddr: bytes.Repeat([]byte{0x31}, len(core.ESDTSCAddress)),
						OriginalTxHash:     bytes.Clone(original),
						CurrentTxHash:      bytes.Repeat([]byte{byte(0x71 + shard)}, common.HashSize),
						AsyncArguments: &vmcommon.AsyncArguments{CallID: bytes.Clone(selected.TransitionID),
							CallerCallID: binary.BigEndian.AppendUint32([]byte{byte(phase)}, shard)},
						Arguments: [][]byte{{byte(vmcommon.Ok)}, []byte(RootNativeReplicaFunctionName),
							bytes.Clone(selected.TransitionID), {byte(phase)}}},
						RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: RegistryAcknowledgmentFunctionName}
					meter, restore = sp238AdminMeter(meta.store)
					refusal := *input
					refusal.VMInput = input.VMInput
					refusal.Arguments = append([][]byte(nil), input.Arguments...)
					refusal.Arguments[0] = []byte{byte(vmcommon.UserError)}
					refundWork := meter.measure(t, func() error { _, readErr := outcome.Outcome(&refusal); return readErr })
					record(key{lineage, phase, 'F', shard}, refundWork)
					callbackWork := meter.measure(t, func() error { _, readErr := outcome.Outcome(input); return readErr })
					restore()
					record(key{lineage, phase, 'A', shard}, callbackWork)
					_, _, e = boundary.Commit()
					require.NoError(t, e)
				}
				_, _, credit, _ := newMeta()
				_, e = credit.ReadCompletedPhase(selected, phase)
				require.NoError(t, e)
			}
			_, boundary, _, gas := newMeta()
			meter, restore := sp238AdminMeter(meta.store)
			terminalWork := meter.measure(t, func() error {
				input := x43R5GasInput(base.selected, RootGasAdvanceFunctionName, []byte{3}, 1000, 0x70)
				_, _, driveErr := gas.Drive(input, 1000)
				return driveErr
			})
			restore()
			record(key{lineage, RootFenceTerminal, 'T', 0}, terminalWork)
			_, _, e = boundary.Commit()
			require.NoError(t, e)
		}
	}
	require.NotZero(t, maxSource)
	require.NotZero(t, maxReplica)
	require.NotZero(t, maxCallback)
	require.NotZero(t, maxRetry)
	require.NotZero(t, maxRefund)
	require.NotZero(t, maxTerminal)
	t.Logf("X43_R2_C8_COMPONENT_MAX source=%d replica=%d callback_per_shard=%d retry_source=%d refund_callback=%d terminal_source=%d",
		maxSource, maxReplica, maxCallback, maxRetry, maxRefund, maxTerminal)
}
