package drwa

import (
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
// The active root price remains unbound. This measures actual native account
// operations of the selected writer/credit path at the admitted Q03 topology
// and converts them using the pinned upstream V9 storage schedule, as the
// existing SP2-38 carrier work qualification does.
func TestC2JRootPaidAckGasR2Measured(t *testing.T) {
	schedule, err := common.LoadGasScheduleConfig(filepath.Join("..", "..", "cmd", "node", "config", "gasSchedules", "gasScheduleV9.toml"))
	require.NoError(t, err)
	units := func(work sp238Work) uint64 {
		return uint64(work.Writes)*schedule[common.BuiltInCost]["SaveKeyValue"] +
			uint64(work.WrittenBytes)*(schedule[common.BaseOperationCost]["PersistPerByte"]+schedule[common.BaseOperationCost]["StorePerByte"]) +
			uint64(work.Reads)*schedule[common.BuiltInCost]["TrieLoadPerNode"] +
			uint64(work.ReadBytes)*schedule[common.BaseOperationCost]["DataCopyPerByte"]
	}
	type observation struct {
		work       sp238Work
		proofBytes int
		proofCount int
	}
	seen := make(map[[2]int]observation)
	seenWriter := make(map[[3]int]sp238Work)
	maxProofBytes, maxProofCount := 0, 0
	var maxAckUnits, maxWriterUnits uint64
	recordWriter := func(repeat int, lineage RootLineage, phase RootFencePhase, step int, work sp238Work) {
		measured := units(work)
		t.Logf("X54_R2_ROOT_WRITER_OBSERVED repeat=%d lineage=%d phase=%d step=%d writes=%d written_bytes=%d reads=%d read_bytes=%d store_gas_units=%d", repeat+1, lineage, phase, step, work.Writes, work.WrittenBytes, work.Reads, work.ReadBytes, measured)
		require.NoError(t, x43R2WithinStorageBudget(x43R2WriterWork, measured),
			"a selected Q03 root-writer step must fit the ADMITted storage component")
		maxWriterUnits = max(maxWriterUnits, measured)
		key := [3]int{int(lineage), int(phase), step}
		if repeat == 0 {
			seenWriter[key] = work
		} else {
			require.Equal(t, seenWriter[key], work, "the same Q03 writer step must reproduce its native work")
		}
		t.Logf("X43_R2_ROOT_WRITER repeat=%d lineage=%d phase=%d step=%d writes=%d written_bytes=%d reads=%d read_bytes=%d store_gas_units=%d", repeat+1, lineage, phase, step, work.Writes, work.WrittenBytes, work.Reads, work.ReadBytes, measured)
	}
	for repeat := 0; repeat < 3; repeat++ {
		for _, lineage := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
			meta := newSP222Node(t, core.MetachainShardId, true)
			selected, _, err := x54Q03Selected(x54Q03PacketBytes(t), lineage)
			require.NoError(t, err)
			x54TestOnlyAssignCreditKeys(&selected)
			selected.Bounds.proofBytes = 1 << 20 // TEST-ONLY ceiling, never R2 selection.
			base := &x54TestOnlyRootSource{selected: selected, initial: true, start: true, terminal: true}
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
			meter, restore := sp238AdminMeter(meta.store)
			work := meter.measure(t, writer.WriteInitial)
			restore()
			recordWriter(repeat, lineage, 0, 0, work)
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			writer, boundary, _ = newOwner()
			meter, restore = sp238AdminMeter(meta.store)
			work = meter.measure(t, writer.Start)
			restore()
			recordWriter(repeat, lineage, 0, 1, work)
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			for phase := RootFenceDisseminating; phase <= RootFenceClearConvergence; phase++ {
				writer, boundary, credit := newOwner()
				evidence := &x43RootAckEvidence{bundles: make([]RootAckEvidence, 3)}
				acks := make([]*sp223Ack, 3)
				proofBytes, proofCount, maxWorksetBytes, maxWorksetCount := 0, 0, 0, 0
				for shard := uint32(0); shard < 3; shard++ {
					ack, _ := x54RootCanonicalAck(t, base.selected, phase, shard)
					acks[shard] = ack
					key, _, e := convergenceAckItem(writer.codec, base.selected.PhaseBindings[phase-RootFenceDisseminating], shard)
					require.NoError(t, e)
					bundle := RootAckEvidence{Ack: x54RootItemEvidence(t, ack, key), Marker: x54RootItemEvidence(t, ack, base.selected.Keys.History)}
					stateKeys := [][]byte{base.selected.Keys.OldVersion, base.selected.Keys.OldIdentity, base.selected.Keys.Current, base.selected.Keys.Fence}
					if phase >= RootFenceTargetReadiness {
						stateKeys = append(stateKeys, base.selected.Keys.TargetVersion, base.selected.Keys.TargetIdentity)
					}
					for _, stateKey := range stateKeys {
						bundle.State = append(bundle.State, x54RootItemEvidence(t, ack, stateKey))
					}
					worksetBytes, worksetCount := 0, 0
					for _, item := range append([][]byte{bundle.Ack, bundle.Marker}, bundle.State...) {
						proofBytes += len(item)
						proofCount++
						worksetBytes += len(item)
						worksetCount++
					}
					maxWorksetBytes = max(maxWorksetBytes, worksetBytes)
					maxWorksetCount = max(maxWorksetCount, worksetCount)
					evidence.bundles[shard] = bundle
				}
				evidence.activate = func(shard uint32) { host.enter(acks[shard]) }
				paid, e := NewRootPaidAckCarrier(writer, credit, evidence, &x43RootAckPrices{price: CarrierPrice{Source: 1}})
				require.NoError(t, e)
				input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallType: vmData.DirectCall, GasProvided: 1,
					Arguments: [][]byte{base.selected.TransitionID, {byte(phase)}}, CallValue: big.NewInt(0)}, RecipientAddr: core.ESDTSCAddress, Function: RootAckCreditFunctionName}
				meter, restore := sp238AdminMeter(meta.store)
				work := meter.measure(t, func() error { _, _, e := paid.Drive(input, 1); return e })
				restore()
				_, _, e = boundary.Commit()
				require.NoError(t, e)
				writer, boundary, _ = newOwner()
				meter, restore = sp238AdminMeter(meta.store)
				advance := meter.measure(t, writer.Advance)
				restore()
				recordWriter(repeat, lineage, phase, 2, advance)
				_, _, e = boundary.Commit()
				require.NoError(t, e)
				require.LessOrEqual(t, uint64(maxWorksetBytes), base.selected.Bounds.proofBytes)
				require.LessOrEqual(t, uint64(maxWorksetCount), base.selected.Bounds.proofCount)
				measured := units(work)
				require.NoError(t, x43R2WithinStorageBudget(x43R2AckWork, measured),
					"a selected Q03 all-shard ACK must fit the ADMITted storage component")
				maxAckUnits = max(maxAckUnits, measured)
				key := [2]int{int(lineage), int(phase)}
				current := observation{work: work, proofBytes: maxWorksetBytes, proofCount: maxWorksetCount}
				if repeat == 0 {
					seen[key] = current
				} else {
					require.Equal(t, seen[key], current, "the same Q03 case must reproduce its native work")
				}
				maxProofBytes = max(maxProofBytes, maxWorksetBytes)
				maxProofCount = max(maxProofCount, maxWorksetCount)
				t.Logf("X43_R2_ROOT_ACK repeat=%d lineage=%d phase=%d writes=%d written_bytes=%d reads=%d read_bytes=%d proof_bytes_all=%d proof_count_all=%d proof_bytes_max_workset=%d proof_count_max_workset=%d store_gas_units=%d", repeat+1, lineage, phase, work.Writes, work.WrittenBytes, work.Reads, work.ReadBytes, proofBytes, proofCount, maxWorksetBytes, maxWorksetCount, measured)
			}
		}
	}
	require.Equal(t, 15074, maxProofBytes, "Q03 observed maximum proof bytes per credit workset")
	require.Equal(t, 8, maxProofCount, "Q03 observed maximum proof count per credit workset")
	require.Equal(t, x43R2AckStorageBudget, maxAckUnits, "the ADMITted ACK bound must match the measured Q03 maximum")
	require.Equal(t, x43R2WriterStorageBudget, maxWriterUnits, "the ADMITted writer bound must match the measured Q03 maximum")
	require.ErrorIs(t, x43R2WithinStorageBudget(x43R2AckWork, maxAckUnits+1), ErrRootEffectivity,
		"one unit above the measured all-shard ACK maximum must refuse the engineering oracle")
	require.ErrorIs(t, x43R2WithinStorageBudget(x43R2WriterWork, maxWriterUnits+1), ErrRootEffectivity,
		"one unit above the measured root-writer maximum must refuse the engineering oracle")
}
