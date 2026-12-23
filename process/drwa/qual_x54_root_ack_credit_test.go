package drwa

import (
	"bytes"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

func x54TestOnlyAssignCreditKeys(s *RootSelectedRecord) {
	for i, binding := range s.PhaseBindings {
		s.CreditKeys[i] = []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root-credit/" + hex.EncodeToString(binding))
	}
}

type x54RootFinalItemFault struct {
	RootFinalItemReader
	key    []byte
	origin bool
	calls  *int
}

func (f *x54RootFinalItemFault) ReadFinalItem(shard uint32, key, evidence []byte) ([]byte, []byte, error) {
	if f.calls != nil {
		*f.calls = *f.calls + 1
	}
	origin, value, err := f.RootFinalItemReader.ReadFinalItem(shard, key, evidence)
	if err == nil && bytes.Equal(key, f.key) {
		if f.origin {
			origin = bytes.Repeat([]byte{0x55}, len(origin))
		} else {
			value = []byte("wrong native value")
		}
	}
	return origin, value, err
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
func TestC2JRootCanonicalCreditRequiresEveryShard(t *testing.T) {
	require.ErrorIs(t, (*RootNativeAckCredit)(nil).Credit(RootFenceDisseminating, 0, nil, nil), ErrRootEffectivity)
	_, err := (*RootNativeAckCredit)(nil).ReadCompletedPhase(RootSelectedRecord{}, RootFenceDisseminating)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = NewRootCanonicalAckSource(nil)
	require.ErrorIs(t, err, ErrRootEffectivity)
	var absent *RootCanonicalAckSource
	_, err = absent.ReadSelectedRoot()
	require.ErrorIs(t, err, ErrRootEffectivity)
	require.ErrorIs(t, absent.VerifyInitial(RootSelectedRecord{}), ErrRootEffectivity)
	require.ErrorIs(t, absent.VerifyStart(RootSelectedRecord{}), ErrRootEffectivity)
	require.ErrorIs(t, absent.VerifyTerminal(RootSelectedRecord{}), ErrRootEffectivity)
	_, err = absent.ReadCompletedPhase(RootSelectedRecord{}, RootFenceDisseminating)
	require.ErrorIs(t, err, ErrRootEffectivity)
	meta := newSP222Node(t, core.MetachainShardId, true)
	selection, _ := x54TestOnlyRootSelection(t)
	x54TestOnlyAssignCreditKeys(&selection.selected)
	source, err := NewRootCanonicalAckSource(selection)
	require.NoError(t, err)
	writer, boundary := x54RootWriter(t, meta.store, source)
	require.NoError(t, writer.WriteInitial())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	writer, boundary = x54RootWriter(t, meta.store, source)
	require.NoError(t, writer.Start())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	unbound, _ := x54RootWriter(t, meta.store, selection)
	_, err = unbound.ReadProgress()
	require.ErrorIs(t, err, ErrRootEffectivity, "selected credit keys forbid substitute completion sources")
	_, err = NewRootNativeAckCredit(writer, nil)
	require.ErrorIs(t, err, ErrRootEffectivity, "a missing canonical reader cannot credit an ACK")
	require.ErrorIs(t, writer.Advance(), ErrRootEffectivity, "no all-shard credit means no target readiness")
}

func TestX58R50RootCreditConstructorRefusesUnselectedAndMissingKeys(t *testing.T) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	selection, _ := x54TestOnlyRootSelection(t)
	source, err := NewRootCanonicalAckSource(selection)
	require.NoError(t, err)
	writer, _ := x54RootWriter(t, meta.store, source)
	_, err = writer.selected()
	require.NoError(t, err)
	_, err = NewRootNativeAckCredit(writer, &ConvergenceHost{})
	require.ErrorIs(t, err, ErrRootEffectivity, "an unselected credit key cannot retain ACK evidence")
	x54TestOnlyAssignCreditKeys(&selection.selected)
	source, err = NewRootCanonicalAckSource(selection)
	require.NoError(t, err)
	writer, _ = x54RootWriter(t, meta.store, source)
	writer.source = &RootCanonicalAckSource{selected: &x54TestOnlyRootSource{}}
	_, err = NewRootNativeAckCredit(writer, &ConvergenceHost{})
	require.ErrorIs(t, err, ErrRootEffectivity, "an invalid selected root cannot install the ACK credit reader")
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
func TestC2JRootInitialRefusesStaleSelectedCreditCoordinate(t *testing.T) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	selection, _ := x54TestOnlyRootSelection(t)
	x54TestOnlyAssignCreditKeys(&selection.selected)
	qualRecordPut(t, meta.store, selection.selected.CreditKeys[0], []byte("stale credit"))
	_, err := meta.store.Commit()
	require.NoError(t, err)
	source, err := NewRootCanonicalAckSource(selection)
	require.NoError(t, err)
	writer, _ := x54RootWriter(t, meta.store, source)
	before, journal := qualSP224State(t, meta.store)
	require.ErrorIs(t, writer.WriteInitial(), ErrRootEffectivity)
	after, afterJournal := qualSP224State(t, meta.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

func x54RootCanonicalAck(t *testing.T, selected RootSelectedRecord, phase RootFencePhase, shard uint32) (*sp223Ack, []byte) {
	t.Helper()
	f := newCanonicalTestFixture(t, shard, core.MetachainShardId)
	base := &x54TestOnlyRootSource{selected: selected, initial: true, start: true, terminal: true}
	replicaSource := &x54TestOnlyAllowReplicaSource{base}
	replica, boundary := x54ReplicaWriter(t, f.s, replicaSource, shard)
	require.NoError(t, replica.WriteInitial())
	_, _, err := boundary.Commit()
	require.NoError(t, err)
	for p := RootFenceDisseminating; p <= phase; p++ {
		replica, boundary = x54ReplicaWriter(t, f.s, replicaSource, shard)
		require.NoError(t, replica.Apply(p))
		_, _, err = boundary.Commit()
		require.NoError(t, err)
	}
	root, err := f.s.RootHash()
	require.NoError(t, err)
	executed := &block.HeaderV3{Nonce: uint64(10 + phase), Round: 21, Epoch: 3, ShardID: shard, ChainID: []byte("unit-chain")}
	f.w.Account.ExecutedHeader = f.encode(t, executed)
	origin := f.hash(f.w.Account.ExecutedHeader)
	carrying := &block.HeaderV3{Nonce: 15, Round: 25, Epoch: 4, ShardID: shard, ChainID: []byte("unit-chain"),
		ExecutionResults: []*block.ExecutionResult{{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: origin, HeaderNonce: executed.Nonce, HeaderRound: 21, HeaderEpoch: 3, RootHash: root}}}}
	f.w.Account.Header = f.encode(t, carrying)
	f.w.HeaderProof = f.proof(t, carrying, f.w.Account.Header)
	f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
	f.metas[0].ShardInfo[0].HeaderHash, f.metas[0].ShardInfo[0].Nonce = origin, executed.Nonce
	f.rechain(t)
	codec, err := newRegistrationRecords(f.s, &marshal.GogoProtoMarshalizer{}, f.reader.accounts.args.Hasher, 4096)
	require.NoError(t, err)
	return &sp223Ack{f: f, shard: shard, origin: origin, codec: codec}, root
}

func x54RootItemEvidence(t *testing.T, ack *sp223Ack, key []byte) []byte {
	t.Helper()
	w := cloneCanonicalResultWitness(ack.f.w)
	var err error
	w.Account, err = ack.f.reader.accounts.BuildNativeWitness(ack.f.s, ack.f.hash(ack.f.w.Account.Header), ack.shard,
		core.SystemAccountAddress, key, ack.f.w.Account, 1<<20)
	require.NoError(t, err)
	return sp223Evidence(t, w)
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
func TestC2JRootCanonicalCreditNativeFinalityAndRestart(t *testing.T) {
	for _, lineage := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
		t.Run(strconv.Itoa(int(lineage)), func(t *testing.T) { x54RunRootCanonicalCredit(t, lineage) })
	}
}

func x54RunRootCanonicalCredit(t *testing.T, lineage RootLineage) {
	x54RunRootCanonicalCreditWithKeys(t, lineage, x54TestOnlyAssignCreditKeys, nil)
}

// The injected selector lets a second qualification case exercise the exact
// independently admitted Q03 keys through this same native proof path.
func x54RunRootCanonicalCreditWithKeys(t *testing.T, lineage RootLineage,
	assign func(*RootSelectedRecord), observe func(RootFencePhase, uint32, []byte, []byte, []byte, [][]byte)) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	schedule, err := common.LoadGasScheduleConfig(filepath.Join("..", "..", "cmd", "node", "config", "gasSchedules", "gasScheduleV9.toml"))
	require.NoError(t, err)
	maxWrites := 0
	measureWriter := func(phase RootFencePhase, step string, run func() error) {
		meter, restore := sp238AdminMeter(meta.store)
		work := meter.measure(t, run)
		restore()
		maxWrites = max(maxWrites, work.Writes)
		units := uint64(work.Writes)*schedule[common.BuiltInCost]["SaveKeyValue"] +
			uint64(work.WrittenBytes)*(schedule[common.BaseOperationCost]["PersistPerByte"]+schedule[common.BaseOperationCost]["StorePerByte"]) +
			uint64(work.Reads)*schedule[common.BuiltInCost]["TrieLoadPerNode"] +
			uint64(work.ReadBytes)*schedule[common.BaseOperationCost]["DataCopyPerByte"]
		t.Logf("X54_R2_ROOT_HISTORY_WRITER lineage=%d phase=%d step=%s writes=%d written_bytes=%d reads=%d read_bytes=%d storage_units=%d", lineage, phase, step, work.Writes, work.WrittenBytes, work.Reads, work.ReadBytes, units)
	}
	selected, _, err := x54Q03Selected(x54Q03PacketBytes(t), lineage)
	require.NoError(t, err)
	assign(&selected)
	base := &x54TestOnlyRootSource{selected: selected, initial: true, start: true, terminal: true}
	base.selected.Bounds.proofBytes = 1 << 20 // TEST-ONLY measurement ceiling, not R2 selection.
	host := sp223New(t, sp223Ample())
	newOwner := func() (*RootNativeWriter, *RollbackContainment, *RootNativeAckCredit) {
		source, err := NewRootCanonicalAckSource(base)
		require.NoError(t, err)
		writer, boundary := x54RootWriter(t, meta.store, source)
		credit, err := NewRootNativeAckCredit(writer, host.host)
		require.NoError(t, err)
		return writer, boundary, credit
	}
	writer, boundary, credit := newOwner()
	measureWriter(0, "initial", writer.WriteInitial)
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	writer, boundary, credit = newOwner()
	measureWriter(0, "start", writer.Start)
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	maxProofBytes, maxAckBytes, maxMarkerBytes, maxCreditBytes, maxProofCount := 0, 0, 0, 0, 0
	for phase := RootFenceDisseminating; phase <= RootFenceClearConvergence; phase++ {
		for shard := uint32(0); shard < 3; shard++ {
			writer, boundary, credit = newOwner()
			if phase == RootFenceDisseminating && shard == 0 {
				require.ErrorIs(t, credit.Credit(phase, 3, nil, nil), ErrRootEffectivity, "foreign shard cannot receive a bit")
				require.ErrorIs(t, credit.Credit(RootFenceTargetReadiness, 0, nil, nil), ErrRootEffectivity, "future phase cannot receive a bit")
			}
			ack, shardRoot := x54RootCanonicalAck(t, base.selected, phase, shard)
			host.enter(ack)
			ackKey, _, err := convergenceAckItem(writer.codec, base.selected.PhaseBindings[phase-RootFenceDisseminating], shard)
			require.NoError(t, err)
			ackProof := x54RootItemEvidence(t, ack, ackKey)
			markerProof := x54RootItemEvidence(t, ack, base.selected.Keys.History)
			stateKeys := [][]byte{base.selected.Keys.OldVersion, base.selected.Keys.OldIdentity,
				base.selected.Keys.Current, base.selected.Keys.Fence}
			if phase >= RootFenceTargetReadiness {
				stateKeys = append(stateKeys, base.selected.Keys.TargetVersion, base.selected.Keys.TargetIdentity)
			}
			stateProofs := make([][]byte, len(stateKeys))
			proofTotal := len(ackProof) + len(markerProof)
			for i, key := range stateKeys {
				stateProofs[i] = x54RootItemEvidence(t, ack, key)
				proofTotal += len(stateProofs[i])
			}
			maxProofBytes = max(maxProofBytes, proofTotal)
			maxProofCount = max(maxProofCount, 2+len(stateProofs))
			maxAckBytes = max(maxAckBytes, len(ackProof))
			maxMarkerBytes = max(maxMarkerBytes, len(markerProof))
			before, journal := qualSP224State(t, meta.store)
			require.ErrorIs(t, writer.Advance(), ErrRootEffectivity, "a partial phase cannot advance")
			require.ErrorIs(t, credit.Credit(phase, shard, markerProof, ackProof, stateProofs...), ErrRootEffectivity, "wrong canonical item")
			require.ErrorIs(t, credit.Credit(phase, shard, []byte("foreign proof"), markerProof, stateProofs...), ErrRootEffectivity, "foreign evidence")
			require.ErrorIs(t, credit.Credit(phase, shard, ackProof, markerProof), ErrRootEffectivity, "missing state proofs")
			if phase == RootFenceDisseminating && shard == 0 {
				calls := 0
				credit.reader = &x54RootFinalItemFault{RootFinalItemReader: host.host, calls: &calls}
				require.ErrorIs(t, credit.Credit(phase, shard, bytes.Repeat([]byte{1}, int(base.selected.Bounds.proofBytes)+1), markerProof, stateProofs...), ErrRootEffectivity, "over-budget evidence")
				require.Zero(t, calls, "proof budget is checked before canonical proof work")
				credit.reader = host.host
			}
			credit.reader = &x54RootFinalItemFault{RootFinalItemReader: host.host, key: base.selected.Keys.History, origin: true}
			require.ErrorIs(t, credit.Credit(phase, shard, ackProof, markerProof, stateProofs...), ErrRootEffectivity, "foreign marker origin")
			credit.reader = &x54RootFinalItemFault{RootFinalItemReader: host.host, key: base.selected.Keys.Current}
			require.ErrorIs(t, credit.Credit(phase, shard, ackProof, markerProof, stateProofs...), ErrRootEffectivity, "wrong proved root coordinate")
			credit.reader = host.host
			after, afterJournal := qualSP224State(t, meta.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
			require.NoError(t, credit.Credit(phase, shard, ackProof, markerProof, stateProofs...))
			if observe != nil {
				observe(phase, shard, shardRoot, ackProof, markerProof, stateProofs)
			}
			creditKey := base.selected.CreditKeys[phase-RootFenceDisseminating]
			maxCreditBytes = max(maxCreditBytes, len(qualRegistryValue(t, meta.store, string(creditKey))))
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			writer, boundary, credit = newOwner()
			require.NoError(t, credit.Credit(phase, shard, ackProof, markerProof, stateProofs...), "exact final duplicate")
			require.Zero(t, meta.store.JournalLen())
			if shard < 2 {
				_, err = credit.ReadCompletedPhase(base.selected, phase)
				require.ErrorIs(t, err, ErrRootEffectivity)
			}
		}
		_, err = credit.ReadCompletedPhase(base.selected, phase)
		require.NoError(t, err)
		measureWriter(phase, "advance", writer.Advance)
		_, _, err = boundary.Commit()
		require.NoError(t, err)
	}
	writer, _, credit = newOwner()
	progress, err := writer.ReadProgress()
	require.NoError(t, err)
	require.Equal(t, RootFenceTerminal, progress.Phase)
	require.True(t, bytes.Equal(progress.Current.Hash, progress.Target.Hash))
	foreign := rootSelectedCopy(base.selected)
	foreign.Keys.Current = append(foreign.Keys.Current, 'x')
	_, err = credit.ReadCompletedPhase(foreign, RootFenceDisseminating)
	require.ErrorIs(t, err, ErrRootEffectivity, "a foreign selected record cannot borrow complete credits")
	keys := append([][]byte(nil), base.selected.keys()...)
	for _, key := range base.selected.CreditKeys {
		keys = append(keys, key)
	}
	maxRecordBytes, maxKeyBytes, retainedBytes := 0, 0, 0
	for _, key := range keys {
		value := qualRegistryValue(t, meta.store, string(key))
		maxRecordBytes = max(maxRecordBytes, len(value))
		maxKeyBytes = max(maxKeyBytes, len(key))
		retainedBytes += len(key) + len(value)
	}
	require.LessOrEqual(t, maxRecordBytes, writer.codec.maxBytes, "native record ceiling")
	require.LessOrEqual(t, uint64(maxRecordBytes), base.selected.Bounds.recordBytes)
	require.LessOrEqual(t, uint64(maxKeyBytes), base.selected.Bounds.keyBytes)
	require.LessOrEqual(t, uint64(retainedBytes), base.selected.Bounds.retainedBytes)
	require.LessOrEqual(t, uint64(maxProofBytes), base.selected.Bounds.proofBytes)
	require.LessOrEqual(t, uint64(maxProofCount), base.selected.Bounds.proofCount)
	t.Logf("R2 SYNTHETIC native measures: recordBytes=%d keyBytes=%d retainedBytes=%d recordsPerWriteMax=%d proofBytes=%d proofCount=%d versions=2 transitions=1 credits=12 ackProofMax=%d markerProofMax=%d creditValueMax=%d", maxRecordBytes, maxKeyBytes, retainedBytes, maxWrites, maxProofBytes, maxProofCount, maxAckBytes, maxMarkerBytes, maxCreditBytes)
	// The production reader reconstructs terminal effectivity and all four
	// complete native credit bitmaps from the committed execution parent.
	history, context := x54CommittedRootAtTip(t, meta, base.selected.Keys.History)
	selectedAtParent, err := history.ReadRootSelectedAt(context)
	require.NoError(t, err)
	allocation, err := history.ReadRootCreditAllocationAt(context, selectedAtParent)
	require.NoError(t, err)
	selectedAtParent.CreditKeys = allocation.Keys
	require.NoError(t, history.VerifyRootTerminalAt(context, selectedAtParent))
	effective, err := history.ReadRootEffectivityAt(context, lineage)
	require.NoError(t, err)
	require.Equal(t, RootFenceTerminal, effective.progress.Phase)
	if observe != nil {
		t.Logf("BA023_PARENT lineage=%d executing=%x predecessor=%x root=%x history_key=%x transition=%x credits=%d", lineage,
			context.Executing, context.Predecessor, context.Root, base.selected.Keys.History,
			selectedAtParent.TransitionID, len(allocation.Keys))
	}
	// A malformed retained bitmap cannot be treated as completed on restart.
	account, err := writer.account()
	require.NoError(t, err)
	require.NoError(t, account.SaveKeyValue(base.selected.CreditKeys[0], []byte("corrupt credit")))
	require.NoError(t, meta.store.SaveAccount(account))
	_, err = meta.store.Commit()
	require.NoError(t, err)
	writer, _, credit = newOwner()
	_, err = credit.ReadCompletedPhase(base.selected, RootFenceDisseminating)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = writer.ReadProgress()
	require.ErrorIs(t, err, ErrRootEffectivity)
	corruptHistory, corruptContext := x54CommittedRootAtTip(t, meta, base.selected.Keys.History)
	_, err = corruptHistory.ReadRootSelectedAt(corruptContext)
	require.ErrorIs(t, err, ErrRootEffectivity, "committed history cannot borrow a malformed credit bitmap")
}
