package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// TEST-ONLY root roster and record allocation. These values are never the
// Q03 selection and give no authentic source or positive admission credit.
// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
type x54TestOnlyRootSource struct {
	selected                 RootSelectedRecord
	receipt                  RootPhaseReceipt
	completed                map[RootFencePhase]RootPhaseReceipt
	initial, start, terminal bool
}

func (s *x54TestOnlyRootSource) IsInterfaceNil() bool { return s == nil }
func (s *x54TestOnlyRootSource) ReadSelectedRoot() (RootSelectedRecord, error) {
	return s.selected, nil
}
func (s *x54TestOnlyRootSource) VerifyInitial(RootSelectedRecord) error {
	if !s.initial {
		return ErrRootEffectivity
	}
	return nil
}
func (s *x54TestOnlyRootSource) VerifyStart(RootSelectedRecord) error {
	if !s.start {
		return ErrRootEffectivity
	}
	return nil
}
func (s *x54TestOnlyRootSource) VerifyTerminal(RootSelectedRecord) error {
	if !s.terminal {
		return ErrRootEffectivity
	}
	return nil
}
func (s *x54TestOnlyRootSource) ReadCompletedPhase(_ RootSelectedRecord, phase RootFencePhase) (RootPhaseReceipt, error) {
	if s.receipt.Phase == phase {
		return s.receipt, nil
	}
	return s.completed[phase], nil
}

func x54TestOnlyRootSelection(t *testing.T) (*x54TestOnlyRootSource, *r04FieldMapping) {
	t.Helper()
	m := r04TestMapping(t, 4096)
	old, _, target := r04TestDraft(t, m, RootDrwaAuthAdmin)
	oldFields, err := m.version(old)
	require.NoError(t, err)
	priorFence, err := m.initial(oldFields.ref)
	require.NoError(t, err)
	keys := RootNativeKeys{
		OldVersion:     []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/old-version"),
		OldIdentity:    []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/old-identity"),
		TargetVersion:  []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/target-version"),
		TargetIdentity: []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/target-identity"),
		Current:        []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/current"),
		Fence:          []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/fence"),
		History:        []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/history"),
	}
	selection := RootSelectedRecord{Old: old, Target: target, TransitionID: r04TestDigest("TEST-ONLY transition"), PriorFence: priorFence, Keys: keys,
		Shards: []uint32{0, 1, 2}, Bounds: r04WorkBounds{recordBytes: 4096, keyBytes: 512, records: 24, retainedBytes: 25000, proofBytes: 4096, proofCount: 16}}
	for i := range selection.PhaseBindings {
		selection.PhaseBindings[i] = r04TestDigest("TEST-ONLY phase " + string(rune('0'+i)))
	}
	return &x54TestOnlyRootSource{selected: selection, completed: make(map[RootFencePhase]RootPhaseReceipt), initial: true, start: true, terminal: true}, m
}

func x54RootWriter(t *testing.T, accounts state.AccountsAdapter, source RootNativeSelectedSource) (*RootNativeWriter, *RollbackContainment) {
	t.Helper()
	boundary, err := NewRollbackContainment(accounts)
	require.NoError(t, err)
	w, err := NewRootNativeWriter(ArgsRootNativeWriter{Accounts: accounts, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), RecordBytes: 4096, Boundary: boundary, Source: source})
	require.NoError(t, err)
	return w, boundary
}

// TEST-ONLY source: it reads the real native metachain and three real shard
// account stores, but does not supply production canonical-finality evidence.
type x54TestOnlyNativeAckSource struct {
	*x54TestOnlyRootSource
	meta   *qualNativeStore
	shards [3]*qualNativeStore
}

// TEST-ONLY selected-header source derives its transition from the metachain
// writer's durable history and the shard's selected execution parent.
type x54TestOnlyHeaderSource struct {
	t                            *testing.T
	native                       *x54TestOnlyNativeAckSource
	root, predecessor, executing []byte
	shard                        uint32
}

type x54TestOnlyChangingReplicaSource struct {
	*x54TestOnlyRootSource
	changedKey []byte
}

func (s *x54TestOnlyChangingReplicaSource) VerifyReplica(_ RootSelectedRecord, _ RootFencePhase, _ uint32) error {
	s.selected.Keys.Current[0] = 'X'
	s.selected.Keys.Current = bytes.Clone(s.changedKey)
	return nil
}

func (s *x54TestOnlyHeaderSource) IsInterfaceNil() bool { return s == nil }
func (s *x54TestOnlyHeaderSource) check(c nativeRootReadContext) error {
	if c.shard != s.shard || !bytes.Equal(c.root, s.root) ||
		!bytes.Equal(c.predecessor, s.predecessor) || !bytes.Equal(c.executing, s.executing) {
		return ErrRootEffectivity
	}
	return nil
}
func (s *x54TestOnlyHeaderSource) selectVerifiedRootLineages(c nativeRootReadContext, token []byte, epoch uint64, ceb []byte) ([]RootLineage, error) {
	if s.check(c) != nil || !bytes.Equal(token, []byte("TEST-ONLY token")) ||
		epoch != 1 || !bytes.Equal(ceb, r04TestDigest("TEST-ONLY ceb")) {
		return nil, ErrRootEffectivity
	}
	return []RootLineage{RootDrwaAuthAdmin}, nil
}
func (s *x54TestOnlyHeaderSource) selectVerifiedRoot(c nativeRootReadContext, lineage RootLineage) (nativeRootSelection, error) {
	if s.check(c) != nil || lineage != RootDrwaAuthAdmin {
		return nativeRootSelection{}, ErrRootEffectivity
	}
	w, _ := x54RootWriter(s.t, s.native.meta, s.native)
	p, err := w.ReadProgress()
	if err != nil {
		return nativeRootSelection{}, err
	}
	m, err := newR04FieldMapping(w.codec)
	if err != nil {
		return nativeRootSelection{}, err
	}
	old, err := m.version(s.native.selected.Old)
	if err != nil {
		return nativeRootSelection{}, err
	}
	target, err := m.version(s.native.selected.Target)
	if err != nil {
		return nativeRootSelection{}, err
	}
	tr := r04TransitionFields{transition: s.native.selected.TransitionID, old: old.ref, target: target.ref}
	k := s.native.selected.Keys
	return nativeRootSelection{version: s.native.selected.Target, versionKey: k.TargetVersion,
		identityKey: k.TargetIdentity, currentKey: k.Current, fenceKey: k.Fence,
		progress: &p, transition: &tr, localActive: false}, nil
}

func (s *x54TestOnlyNativeAckSource) VerifyReplica(selected RootSelectedRecord, phase RootFencePhase, shard uint32) error {
	if shard >= uint32(len(s.shards)) || s.meta == nil {
		return ErrRootEffectivity
	}
	codec, e := newRegistrationRecords(s.meta, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	if e != nil {
		return ErrRootEffectivity
	}
	m, e := newR04FieldMapping(codec)
	if e != nil {
		return ErrRootEffectivity
	}
	old, e := m.version(selected.Old)
	if e != nil {
		return ErrRootEffectivity
	}
	target, e := m.version(selected.Target)
	if e != nil {
		return ErrRootEffectivity
	}
	tr := r04TransitionFields{transition: selected.TransitionID, old: old.ref, target: target.ref}
	account, e := s.meta.GetExistingAccount(core.SystemAccountAddress)
	if e != nil {
		return ErrRootEffectivity
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok {
		return ErrRootEffectivity
	}
	current := old.currentValue
	fence, e := m.initial(old.ref)
	if e != nil {
		return ErrRootEffectivity
	}
	if phase >= RootFenceDisseminating {
		fence, e = m.fence(tr, true)
	}
	if phase >= RootFenceCurrentConvergence {
		current = target.currentValue
	}
	if phase >= RootFenceClearConvergence {
		fence, e = m.fence(tr, false)
	}
	if e != nil || rootNativeValue(user, selected.Keys.Current, current) != nil ||
		rootNativeValue(user, selected.Keys.Fence, fence) != nil {
		return ErrRootEffectivity
	}
	if phase >= RootFenceTargetReadiness && rootNativeValue(user, selected.Keys.TargetVersion, target.body) != nil {
		return ErrRootEffectivity
	}
	return nil
}

func (s *x54TestOnlyNativeAckSource) ReadCompletedPhase(selected RootSelectedRecord, phase RootFencePhase) (RootPhaseReceipt, error) {
	if phase < RootFenceDisseminating || phase > RootFenceClearConvergence {
		return RootPhaseReceipt{}, ErrRootEffectivity
	}
	codec, err := newRegistrationRecords(s.meta, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	if err != nil {
		return RootPhaseReceipt{}, err
	}
	var values [][]byte
	for shard, store := range s.shards {
		key, expected, e := convergenceAckItem(codec, selected.PhaseBindings[phase-RootFenceDisseminating], uint32(shard))
		if e != nil {
			return RootPhaseReceipt{}, e
		}
		account, e := store.GetExistingAccount(core.SystemAccountAddress)
		if e != nil || rootNativeValue(account.(state.UserAccountHandler), key, expected) != nil {
			return RootPhaseReceipt{}, ErrRootEffectivity
		}
		values = append(values, expected)
	}
	old, e := (&r04FieldMapping{codec: codec}).version(selected.Old)
	if e != nil {
		return RootPhaseReceipt{}, e
	}
	target, e := (&r04FieldMapping{codec: codec}).version(selected.Target)
	if e != nil {
		return RootPhaseReceipt{}, e
	}
	joined, e := codec.frameBatch(true, values...)
	if e != nil {
		return RootPhaseReceipt{}, e
	}
	return RootPhaseReceipt{Phase: phase, TransitionID: bytes.Clone(selected.TransitionID), Lineage: old.ref.lineage,
		Old: old.ref.version, Target: target.ref.version, Binding: bytes.Clone(selected.PhaseBindings[phase-RootFenceDisseminating]),
		Shards: []uint32{0, 1, 2}, Commitment: codec.hasher.Compute(string(joined))}, nil
}

func x54ReplicaWriter(t *testing.T, accounts state.AccountsAdapter, source RootNativeReplicaSource, shard uint32) (*RootNativeReplicaWriter, *RollbackContainment) {
	t.Helper()
	boundary, err := NewRollbackContainment(accounts)
	require.NoError(t, err)
	w, err := NewRootNativeReplicaWriter(ArgsRootNativeReplicaWriter{Accounts: accounts, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), RecordBytes: 4096, Boundary: boundary, Source: source, Shard: shard})
	require.NoError(t, err)
	return w, boundary
}

func TestC2JRootHistoryAtSelectedHeaderQ03NativeACKs(t *testing.T) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	selected, _, err := x54Q03Selected(x54Q03PacketBytes(t), RootDrwaAuthAdmin)
	require.NoError(t, err)
	base := &x54TestOnlyRootSource{selected: selected, completed: make(map[RootFencePhase]RootPhaseReceipt), initial: true, start: true, terminal: true}
	source := &x54TestOnlyNativeAckSource{x54TestOnlyRootSource: base, meta: meta.store}
	var shardNodes [3]*sp222Node
	for i := range source.shards {
		shardNodes[i] = newSP222Node(t, uint32(i), true)
		source.shards[i] = shardNodes[i].store
	}
	w, boundary := x54RootWriter(t, meta.store, source)
	// Round 57: every read before each step's success keeps its class.
	qualR57FaultUntilSuccess(t, meta.store, w.WriteInitial, "root WriteInitial")
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	for shard := range source.shards {
		replica, owned := x54ReplicaWriter(t, source.shards[shard], source, uint32(shard))
		qualR57FaultUntilSuccess(t, shardNodes[shard].store, replica.WriteInitial, "root replica WriteInitial")
		_, _, err = owned.Commit()
		require.NoError(t, err)
	}
	w, boundary = x54RootWriter(t, meta.store, source)
	qualR57FaultUntilSuccess(t, meta.store, w.Start, "root Start")
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	for phase := RootFenceDisseminating; phase <= RootFenceClearConvergence; phase++ {
		for shard := range source.shards {
			replica, owned := x54ReplicaWriter(t, source.shards[shard], source, uint32(shard))
			qualR57FaultUntilSuccess(t, shardNodes[shard].store, func() error { return replica.Apply(phase) }, "root replica Apply")
			_, _, err = owned.Commit()
			require.NoError(t, err)
			if shard < len(source.shards)-1 {
				before, journal := qualSP224State(t, meta.store)
				pending, _ := x54RootWriter(t, meta.store, source)
				requireR57Deterministic(t, pending.Advance(), ErrRootEffectivity, "missing native shard ACK at phase %d", phase)
				after, afterJournal := qualSP224State(t, meta.store)
				require.Equal(t, before, after)
				require.Equal(t, journal, afterJournal)
			}
			if shard == 0 {
				rootBefore, e := source.shards[shard].RootHash()
				require.NoError(t, e)
				replica, owned = x54ReplicaWriter(t, source.shards[shard], source, uint32(shard))
				require.NoError(t, replica.Apply(phase), "exact redrive")
				_, _, e = owned.Commit()
				require.NoError(t, e)
				rootAfter, e := source.shards[shard].RootHash()
				require.NoError(t, e)
				require.Equal(t, rootBefore, rootAfter, "redrive cannot advance local state twice")
				if phase < RootFenceClearConvergence {
					replica, _ = x54ReplicaWriter(t, source.shards[shard], source, uint32(shard))
					require.ErrorIs(t, replica.Apply(phase+1), ErrRootEffectivity, "future metachain phase")
				}
			}
		}
		w, boundary = x54RootWriter(t, meta.store, source)
		qualR57FaultUntilSuccess(t, meta.store, w.Advance, "root Advance")
		_, _, err = boundary.Commit()
		require.NoError(t, err)
	}
	w, _ = x54RootWriter(t, meta.store, source)
	p, err := w.ReadProgress()
	require.NoError(t, err)
	require.Equal(t, RootFenceTerminal, p.Phase)
	qualR57EveryPositionNodeLocal(t, meta.store, func() error { _, e := w.ReadProgress(); return e }, "root ReadProgress")
	for shard := range source.shards {
		m := r04TestMapping(t, 4096)
		old, err := m.version(source.selected.Old)
		require.NoError(t, err)
		tr := r04TransitionFields{transition: source.selected.TransitionID, old: old.ref, target: pToReference(t, m, source.selected.Target)}
		clear, err := m.fence(tr, false)
		require.NoError(t, err)
		require.Equal(t, clear, qualRegistryValue(t, source.shards[shard], string(source.selected.Keys.Fence)))
	}
	// The receiver now observes the records that the native replica writer
	// actually committed at the selected prior header on shard zero.
	n := shardNodes[0]
	root, err := n.store.RootHash()
	require.NoError(t, err)
	n.store = qualSP224Reopen(t, n.store)
	source.shards[0] = n.store
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(), HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
	}})
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args := n.imp.args
	args.Accounts = n.store
	args.Activation = func(uint32, uint64) error { return nil }
	args.RecipientProofTrieDepth = 5
	prior := newNativeExecutionPriorReader(args, chain, flags)
	require.NotNil(t, prior)
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	prior.active, err = prior.capture(h, n.hash(h))
	require.NoError(t, err)
	ctx, err := clock.Begin(h)
	require.NoError(t, err)
	defer clock.End(ctx)
	headerSource := &x54TestOnlyHeaderSource{t: t, native: source, root: root,
		predecessor: n.tipHash, executing: n.hash(h), shard: 0}
	reader, err := newNativeRootFenceReader(prior, ctx, headerSource)
	require.NoError(t, err)
	local, err := reader.ReadVerifiedLocalRootEffectivity(0, RootDrwaAuthAdmin)
	require.NoError(t, err)
	require.Equal(t, RootFenceTerminal, local.Read.Transition.Phase)
	require.True(t, local.Read.Current.equal(p.Target))
	require.False(t, local.LocalActive)
	full, err := reader.ReadVerifiedRootEffectivity([]byte("TEST-ONLY token"), 1, r04TestDigest("TEST-ONLY ceb"))
	require.NoError(t, err)
	require.Equal(t, []RootLineage{RootDrwaAuthAdmin}, full.Required)
	require.Len(t, full.Reads, 1)
	// A foreign selected parent cannot borrow the writer's durable progress.
	headerSource.root = r04TestDigest("foreign selected root")
	_, err = reader.ReadVerifiedLocalRootEffectivity(0, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootEffectivity)
}

func pToReference(t *testing.T, m *r04FieldMapping, draft r04VersionDraft) r04Reference {
	t.Helper()
	f, err := m.version(draft)
	require.NoError(t, err)
	return f.ref
}

func TestC2JRootHistoryTestOnlySelectedRecordRefusals(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	w, _ := x54RootWriter(t, n.store, source)
	before, journal := qualSP224State(t, n.store)
	source.selected.Keys.Current = bytes.Clone(source.selected.Keys.Fence)
	require.ErrorIs(t, w.WriteInitial(), ErrRootEffectivity, "overlapping current and fence keys")
	source.selected.Keys.Current = []byte("unprotected-current")
	require.ErrorIs(t, w.WriteInitial(), ErrRootEffectivity, "unprotected selected key")
	source.selected.Keys.Current = []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/current")
	source.selected.Shards = []uint32{0, 2}
	require.ErrorIs(t, w.WriteInitial(), ErrRootEffectivity, "incomplete execution-shard set")
	source.selected.Shards = []uint32{0, 1, 2}
	source.selected.PhaseBindings[1] = bytes.Clone(source.selected.PhaseBindings[0])
	require.ErrorIs(t, w.WriteInitial(), ErrRootEffectivity, "reused phase allocation")
	source.selected.PhaseBindings[1] = r04TestDigest("TEST-ONLY phase 1")
	source.initial = false
	require.ErrorIs(t, w.WriteInitial(), ErrRootEffectivity, "unproved initial root")
	source.initial = true
	source.selected.Bounds.retainedBytes = 1
	require.ErrorIs(t, w.WriteInitial(), ErrRootEffectivity, "unfunded retained root work")
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

func TestC2JRootHistoryTestOnlyReplicaUsesVerifiedSelection(t *testing.T) {
	n := newSP222Node(t, 0, true)
	base, m := x54TestOnlyRootSelection(t)
	original := bytes.Clone(base.selected.Keys.Current)
	source := &x54TestOnlyChangingReplicaSource{x54TestOnlyRootSource: base,
		changedKey: []byte(core.ProtectedKeyPrefix + "TEST-ONLY/foreign-current")}
	w, boundary := x54ReplicaWriter(t, n.store, source, 0)
	require.NoError(t, w.WriteInitial())
	_, _, err := boundary.Commit()
	require.NoError(t, err)
	old, err := m.version(base.selected.Old)
	require.NoError(t, err)
	require.Equal(t, old.currentValue, qualRegistryValue(t, n.store, string(original)))
	require.Empty(t, qualRegistryValue(t, n.store, string(source.changedKey)))
}

func TestC2JRootHistoryAtSelectedHeaderTestOnlyWriter(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, true)
	source, mapping := x54TestOnlyRootSelection(t)
	old, err := mapping.version(source.selected.Old)
	require.NoError(t, err)
	target, err := mapping.version(source.selected.Target)
	require.NoError(t, err)
	w, boundary := x54RootWriter(t, n.store, source)
	built, err := w.selected()
	require.NoError(t, err)
	require.NoError(t, w.preflight(built, []r04RecordWork{{source.selected.Keys.OldVersion, old.body},
		{source.selected.Keys.OldIdentity, old.ref.version.Hash}, {source.selected.Keys.Current, old.currentValue},
		{source.selected.Keys.Fence, built.initial}}))
	require.NoError(t, w.WriteInitial())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	require.Equal(t, old.body, qualRegistryValue(t, n.store, string(source.selected.Keys.OldVersion)))
	require.Equal(t, old.currentValue, qualRegistryValue(t, n.store, string(source.selected.Keys.Current)))
	w, boundary = x54RootWriter(t, n.store, source)
	built, err = w.selected()
	require.NoError(t, err)
	initialAccount, err := w.account()
	require.NoError(t, err)
	require.NoError(t, w.initialState(initialAccount, built))
	source.start = false
	require.ErrorIs(t, w.Start(), ErrRootEffectivity, "unproved governed start")
	source.start = true
	require.NoError(t, w.Start())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	require.NotEmpty(t, qualRegistryValue(t, n.store, string(source.selected.Keys.History)))
	// Rebuild the native accounts database at the committed root. No writer or
	// account pointer from the pre-restart process is reused.
	n.store = qualSP224Reopen(t, n.store)

	// A partial, foreign, stale or wrong-phase receipt never advances the
	// pointer. Only exact canonical all-shard receipts permit the next phase.
	for phase := RootFenceDisseminating; phase <= RootFenceClearConvergence; phase++ {
		w, boundary = x54RootWriter(t, n.store, source)
		before, journal := qualSP224State(t, n.store)
		source.receipt = RootPhaseReceipt{Phase: phase, TransitionID: bytes.Clone(source.selected.TransitionID),
			Lineage: RootDrwaAuthAdmin, Old: old.ref.version, Target: target.ref.version,
			Binding: bytes.Clone(source.selected.PhaseBindings[phase-RootFenceDisseminating]),
			Shards:  []uint32{0, 1}, Commitment: r04TestDigest("TEST-ONLY receipt")}
		require.ErrorIs(t, w.Advance(), ErrRootEffectivity, "partial ACK at phase %d", phase)
		wrong := source.receipt
		wrong.Shards = []uint32{0, 1, 2}
		wrong.TransitionID = r04TestDigest("foreign transition")
		source.receipt = wrong
		require.ErrorIs(t, w.Advance(), ErrRootEffectivity, "foreign ACK at phase %d", phase)
		wrong.TransitionID = bytes.Clone(source.selected.TransitionID)
		wrong.Binding = r04TestDigest("stale phase binding")
		source.receipt = wrong
		require.ErrorIs(t, w.Advance(), ErrRootEffectivity, "stale ACK at phase %d", phase)
		wrong.Binding = bytes.Clone(source.selected.PhaseBindings[phase-RootFenceDisseminating])
		wrong.Shards = []uint32{0, 2, 1}
		source.receipt = wrong
		require.ErrorIs(t, w.Advance(), ErrRootEffectivity, "reordered ACK set at phase %d", phase)
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, before, after, "hostile ACK cannot change native state")
		require.Equal(t, journal, afterJournal, "hostile ACK cannot change the native journal")
		wrong.Shards = []uint32{0, 1, 2}
		source.receipt = wrong
		if phase == RootFenceClearConvergence {
			source.terminal = false
			require.ErrorIs(t, w.Advance(), ErrRootEffectivity, "unproved terminal")
			source.terminal = true
		}
		require.NoError(t, w.Advance())
		source.completed[phase] = wrong
		_, _, err = boundary.Commit()
		require.NoError(t, err)
		if phase == RootFenceTargetReadiness {
			n.store = qualSP224Reopen(t, n.store)
		}
		if phase < RootFenceTargetReadiness {
			require.Equal(t, old.currentValue, qualRegistryValue(t, n.store, string(source.selected.Keys.Current)))
		} else {
			require.Equal(t, target.currentValue, qualRegistryValue(t, n.store, string(source.selected.Keys.Current)))
		}
	}
	w, _ = x54RootWriter(t, n.store, source)
	p, err := w.ReadProgress()
	require.NoError(t, err)
	require.Equal(t, RootFenceTerminal, p.Phase)
	require.False(t, p.Active)
	require.Equal(t, []uint32{0, 1, 2}, p.ClearACK)
	require.Equal(t, target.body, qualRegistryValue(t, n.store, string(source.selected.Keys.TargetVersion)))
	require.ErrorIs(t, w.Advance(), ErrRootEffectivity, "terminal cannot advance twice")
	firstHistory := bytes.Clone(qualRegistryValue(t, n.store, string(source.selected.Keys.History)))
	// A later rotation starts from the durable terminal fence and retains the
	// prior version body while selecting new target and history coordinates.
	first := source.selected
	priorClear, err := mapping.fence(r04TransitionFields{transition: first.TransitionID, old: old.ref, target: target.ref}, false)
	require.NoError(t, err)
	third := first.Target
	third.version = 3
	third.predecessor = &target.ref
	third.members = append([]r04Member(nil), third.members...)
	for i, member := range third.members {
		member.identity = bytes.Clone(member.identity)
		member.identity[29] = 2
		third.members[i] = member
	}
	source.selected = RootSelectedRecord{Old: first.Target, Target: third,
		TransitionID: r04TestDigest("TEST-ONLY second transition"), PriorFence: priorClear,
		Keys: RootNativeKeys{OldVersion: first.Keys.TargetVersion, OldIdentity: first.Keys.TargetIdentity,
			TargetVersion:  []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/third-version"),
			TargetIdentity: []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/third-identity"),
			Current:        first.Keys.Current, Fence: first.Keys.Fence,
			History: []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/second-history")},
		Shards: first.Shards, Bounds: first.Bounds}
	for i := range source.selected.PhaseBindings {
		source.selected.PhaseBindings[i] = r04TestDigest("TEST-ONLY second phase " + string(rune('0'+i)))
	}
	source.completed = make(map[RootFencePhase]RootPhaseReceipt)
	source.receipt = RootPhaseReceipt{}
	thirdFields, err := mapping.version(third)
	require.NoError(t, err)
	w, boundary = x54RootWriter(t, n.store, source)
	require.NoError(t, w.Start())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	secondHistory, secondContext := x54CommittedRootAtTip(t, n, source.selected.Keys.History)
	secondSelected, err := secondHistory.ReadRootSelectedAt(secondContext)
	require.NoError(t, err, "the second native rotation retains its exact terminal predecessor fence")
	require.Equal(t, uint64(2), secondSelected.Old.version)
	for phase := RootFenceDisseminating; phase <= RootFenceClearConvergence; phase++ {
		source.receipt = RootPhaseReceipt{Phase: phase, TransitionID: bytes.Clone(source.selected.TransitionID),
			Lineage: RootDrwaAuthAdmin, Old: target.ref.version, Target: thirdFields.ref.version,
			Binding: bytes.Clone(source.selected.PhaseBindings[phase-RootFenceDisseminating]),
			Shards:  []uint32{0, 1, 2}, Commitment: r04TestDigest("TEST-ONLY second receipt " + string(rune('0'+phase)))}
		w, boundary = x54RootWriter(t, n.store, source)
		require.NoError(t, w.Advance())
		source.completed[phase] = source.receipt
		_, _, err = boundary.Commit()
		require.NoError(t, err)
	}
	w, _ = x54RootWriter(t, n.store, source)
	p, err = w.ReadProgress()
	require.NoError(t, err)
	require.Equal(t, RootFenceTerminal, p.Phase)
	require.Equal(t, thirdFields.currentValue, qualRegistryValue(t, n.store, string(source.selected.Keys.Current)))
	require.Equal(t, target.body, qualRegistryValue(t, n.store, string(first.Keys.TargetVersion)))
	require.Equal(t, firstHistory, qualRegistryValue(t, n.store, string(first.Keys.History)))
}
