package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x54TestOnlyAllowReplicaSource struct{ *x54TestOnlyRootSource }

func (s *x54TestOnlyAllowReplicaSource) VerifyReplica(RootSelectedRecord, RootFencePhase, uint32) error {
	return nil
}

type x54TestOnlyDenyReplicaSource struct{ *x54TestOnlyRootSource }

func (s *x54TestOnlyDenyReplicaSource) VerifyReplica(RootSelectedRecord, RootFencePhase, uint32) error {
	return ErrRootEffectivity
}

// The wrapped store still executes against the real native AccountsDB. Only
// one selected system-account read is failed to model native unavailability.
type x54TestOnlyAccountReadFault struct {
	*qualNativeStore
	read, failAt int
}

var _ state.AccountsAdapter = (*x54TestOnlyAccountReadFault)(nil)

func (s *x54TestOnlyAccountReadFault) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	s.read++
	if s.read == s.failAt {
		return nil, errors.New("synthetic native account read unavailable")
	}
	return s.qualNativeStore.GetExistingAccount(address)
}

// The fault is returned after a real native key write. Rollback must remove
// the partially staged root, not merely suppress the returned error.
type x54TestOnlyKeyWriteFault struct {
	*qualNativeStore
	writes, failAt int
}

var _ state.AccountsAdapter = (*x54TestOnlyKeyWriteFault)(nil)

type x54TestOnlyKeyWriteFaultAccount struct {
	state.UserAccountHandler
	fault *x54TestOnlyKeyWriteFault
}

func (s *x54TestOnlyKeyWriteFault) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	account, err := s.qualNativeStore.GetExistingAccount(address)
	if err != nil {
		return account, err
	}
	return &x54TestOnlyKeyWriteFaultAccount{UserAccountHandler: account.(state.UserAccountHandler), fault: s}, nil
}

func (s *x54TestOnlyKeyWriteFault) SaveAccount(account vmcommon.AccountHandler) error {
	if wrapped, ok := account.(*x54TestOnlyKeyWriteFaultAccount); ok {
		account = wrapped.UserAccountHandler
	}
	return s.qualNativeStore.SaveAccount(account)
}

func (a *x54TestOnlyKeyWriteFaultAccount) SaveKeyValue(key, value []byte) error {
	if err := a.UserAccountHandler.SaveKeyValue(key, value); err != nil {
		return err
	}
	a.fault.writes++
	if a.fault.writes == a.fault.failAt {
		return errors.New("synthetic native key write unavailable")
	}
	return nil
}

func TestC2JRootNativePartialKeyWriteFaultRollsBack(t *testing.T) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	w, boundary := x54RootWriter(t, meta.store, source)
	require.NoError(t, w.WriteInitial())
	_, _, err := boundary.Commit()
	require.NoError(t, err)
	metaFault := &x54TestOnlyKeyWriteFault{qualNativeStore: meta.store, failAt: 2}
	w, _ = x54RootWriter(t, metaFault, source)
	before, journal := qualSP224State(t, meta.store)
	require.Error(t, w.Start())
	require.Equal(t, 2, metaFault.writes)
	after, afterJournal := qualSP224State(t, meta.store)
	require.Equal(t, before, after, "partial native fence and history write must roll back")
	require.Equal(t, journal, afterJournal)

	shard := newSP222Node(t, 0, true)
	replicaSource := &x54TestOnlyAllowReplicaSource{source}
	replica, owned := x54ReplicaWriter(t, shard.store, replicaSource, 0)
	require.NoError(t, replica.WriteInitial())
	_, _, err = owned.Commit()
	require.NoError(t, err)
	shardFault := &x54TestOnlyKeyWriteFault{qualNativeStore: shard.store, failAt: 2}
	replica, _ = x54ReplicaWriter(t, shardFault, replicaSource, 0)
	before, journal = qualSP224State(t, shard.store)
	require.Error(t, replica.Apply(RootFenceDisseminating))
	require.Equal(t, 2, shardFault.writes)
	after, afterJournal = qualSP224State(t, shard.store)
	require.Equal(t, before, after, "partial native replica and ACK write must roll back")
	require.Equal(t, journal, afterJournal)
}

func TestC2JRootNativeWriterRefusesUnavailableAccountAtEachBoundary(t *testing.T) {
	for _, tc := range []struct {
		name   string
		phase  string
		failAt int
	}{
		{"initial preflight", "initial", 1},
		{"initial journal", "initial", 2},
		{"start preflight", "start", 1},
		{"start journal", "start", 2},
		{"progress read", "progress", 1},
		{"advance read", "advance", 1},
		{"advance journal", "advance", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newSP222Node(t, core.MetachainShardId, true)
			source, mapping := x54TestOnlyRootSelection(t)
			if tc.phase != "initial" {
				w, boundary := x54RootWriter(t, n.store, source)
				require.NoError(t, w.WriteInitial())
				_, _, err := boundary.Commit()
				require.NoError(t, err)
			}
			if tc.phase == "progress" || tc.phase == "advance" {
				w, boundary := x54RootWriter(t, n.store, source)
				require.NoError(t, w.Start())
				_, _, err := boundary.Commit()
				require.NoError(t, err)
			}
			if tc.phase == "advance" {
				old, err := mapping.version(source.selected.Old)
				require.NoError(t, err)
				target, err := mapping.version(source.selected.Target)
				require.NoError(t, err)
				source.receipt = RootPhaseReceipt{Phase: RootFenceDisseminating,
					TransitionID: bytes.Clone(source.selected.TransitionID), Lineage: RootDrwaAuthAdmin,
					Old: old.ref.version, Target: target.ref.version, Binding: bytes.Clone(source.selected.PhaseBindings[0]),
					Shards: []uint32{0, 1, 2}, Commitment: r04TestDigest("complete native read fault receipt")}
			}
			fault := &x54TestOnlyAccountReadFault{qualNativeStore: n.store, failAt: tc.failAt}
			w, _ := x54RootWriter(t, fault, source)
			before, journal := qualSP224State(t, n.store)
			switch tc.phase {
			case "initial":
				require.Error(t, w.WriteInitial())
			case "start":
				require.Error(t, w.Start())
			case "progress":
				_, err := w.ReadProgress()
				require.Error(t, err)
			case "advance":
				require.Error(t, w.Advance())
			}
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

func TestC2JRootNativeReplicaRefusesUnavailableAccountAtEachBoundary(t *testing.T) {
	for _, failAt := range []int{1, 2, 3} {
		t.Run(string(rune('0'+failAt)), func(t *testing.T) {
			n := newSP222Node(t, 0, true)
			base, _ := x54TestOnlyRootSelection(t)
			source := &x54TestOnlyAllowReplicaSource{base}
			replica, owned := x54ReplicaWriter(t, n.store, source, 0)
			require.NoError(t, replica.WriteInitial())
			_, _, err := owned.Commit()
			require.NoError(t, err)
			fault := &x54TestOnlyAccountReadFault{qualNativeStore: n.store, failAt: failAt}
			replica, _ = x54ReplicaWriter(t, fault, source, 0)
			before, journal := qualSP224State(t, n.store)
			require.Error(t, replica.Apply(RootFenceDisseminating))
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

func TestC2JRootNativeReplicaRequiresCanonicalObjectBeforeInitial(t *testing.T) {
	n := newSP222Node(t, 0, true)
	base, _ := x54TestOnlyRootSelection(t)
	source := &x54TestOnlyDenyReplicaSource{base}
	replica, _ := x54ReplicaWriter(t, n.store, source, 0)
	before, journal := qualSP224State(t, n.store)
	require.ErrorIs(t, replica.WriteInitial(), ErrRootEffectivity)
	require.ErrorIs(t, replica.Apply(RootFenceDisseminating), ErrRootEffectivity)
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

func TestC2JRootNativeSaveFaultRollsBackMetaAndReplica(t *testing.T) {
	fault := errors.New("synthetic native save fault")
	meta := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	w, boundary := x54RootWriter(t, meta.store, source)
	before, journal := qualSP224State(t, meta.store)
	meta.store.saveErr = fault
	require.Error(t, w.WriteInitial())
	meta.store.saveErr = nil
	after, afterJournal := qualSP224State(t, meta.store)
	require.Equal(t, before, after, "failed initial save cannot leave a root")
	require.Equal(t, journal, afterJournal)
	w, boundary = x54RootWriter(t, meta.store, source)
	require.NoError(t, w.WriteInitial())
	_, _, err := boundary.Commit()
	require.NoError(t, err)
	w, boundary = x54RootWriter(t, meta.store, source)
	before, journal = qualSP224State(t, meta.store)
	meta.store.saveErr = fault
	require.Error(t, w.Start())
	meta.store.saveErr = nil
	after, afterJournal = qualSP224State(t, meta.store)
	require.Equal(t, before, after, "failed fence save cannot leave an active fence")
	require.Equal(t, journal, afterJournal)
	w, boundary = x54RootWriter(t, meta.store, source)
	require.NoError(t, w.Start())
	_, _, err = boundary.Commit()
	require.NoError(t, err)

	shard := newSP222Node(t, 0, true)
	allow := &x54TestOnlyAllowReplicaSource{source}
	replica, owned := x54ReplicaWriter(t, shard.store, allow, 0)
	require.NoError(t, replica.WriteInitial())
	_, _, err = owned.Commit()
	require.NoError(t, err)
	replica, owned = x54ReplicaWriter(t, shard.store, allow, 0)
	before, journal = qualSP224State(t, shard.store)
	shard.store.saveErr = fault
	require.Error(t, replica.Apply(RootFenceDisseminating))
	shard.store.saveErr = nil
	after, afterJournal = qualSP224State(t, shard.store)
	require.Equal(t, before, after, "failed replica save cannot leave fence or ACK")
	require.Equal(t, journal, afterJournal)
	replica, owned = x54ReplicaWriter(t, shard.store, allow, 0)
	require.NoError(t, replica.Apply(RootFenceDisseminating))
	_, _, err = owned.Commit()
	require.NoError(t, err)
}

func TestC2JRootNativeAdvanceRequiresProofBudgetBeforeTarget(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, true)
	source, mapping := x54TestOnlyRootSelection(t)
	source.selected.Bounds.proofBytes = 1
	old, err := mapping.version(source.selected.Old)
	require.NoError(t, err)
	target, err := mapping.version(source.selected.Target)
	require.NoError(t, err)
	w, boundary := x54RootWriter(t, n.store, source)
	require.NoError(t, w.WriteInitial())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	w, boundary = x54RootWriter(t, n.store, source)
	require.NoError(t, w.Start())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	source.receipt = RootPhaseReceipt{Phase: RootFenceDisseminating,
		TransitionID: bytes.Clone(source.selected.TransitionID), Lineage: RootDrwaAuthAdmin,
		Old: old.ref.version, Target: target.ref.version, Binding: bytes.Clone(source.selected.PhaseBindings[0]),
		Shards: []uint32{0, 1, 2}, Commitment: r04TestDigest("complete but unfunded proof")}
	w, _ = x54RootWriter(t, n.store, source)
	before, journal := qualSP224State(t, n.store)
	require.ErrorIs(t, w.Advance(), ErrRootEffectivity)
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	require.Nil(t, qualRegistryValue(t, n.store, string(source.selected.Keys.TargetVersion)))
}

func TestC2JRootNativeWriterRejectsUnselectedAndUnownedInputs(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	boundary, err := NewRollbackContainment(n.store)
	require.NoError(t, err)
	args := ArgsRootNativeWriter{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), RecordBytes: 4096, Boundary: boundary, Source: source}
	bad := args
	bad.Accounts = nil
	_, err = NewRootNativeWriter(bad)
	require.ErrorIs(t, err, ErrRootEffectivity)
	bad = args
	bad.Boundary = nil
	_, err = NewRootNativeWriter(bad)
	require.ErrorIs(t, err, ErrRootEffectivity)
	bad = args
	bad.Source = nil
	_, err = NewRootNativeWriter(bad)
	require.ErrorIs(t, err, ErrRootEffectivity)
	bad = args
	bad.Accounts = newSP222Node(t, 0, true).store
	_, err = NewRootNativeWriter(bad)
	require.ErrorIs(t, err, ErrRootEffectivity, "native boundary must own this store")
	bad = args
	bad.RecordBytes = 0
	_, err = NewRootNativeWriter(bad)
	require.ErrorIs(t, err, ErrRootEffectivity)
	bad = args
	bad.Hasher = &testscommon.HasherStub{SizeCalled: func() int { return 16 }}
	_, err = NewRootNativeWriter(bad)
	require.ErrorIs(t, err, ErrRootEffectivity, "non-chain hash width")
	require.True(t, (*RootNativeWriter)(nil).IsInterfaceNil())
	require.True(t, (*RootNativeReplicaWriter)(nil).IsInterfaceNil())
	_, err = (*RootNativeWriter)(nil).selected()
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = (*RootNativeReplicaWriter)(nil).selected()
	require.ErrorIs(t, err, ErrRootEffectivity)
	replicaArgs := ArgsRootNativeReplicaWriter{Accounts: n.store, Marshaller: args.Marshaller,
		Hasher: args.Hasher, RecordBytes: 4096, Boundary: boundary, Shard: core.MetachainShardId}
	_, err = NewRootNativeReplicaWriter(replicaArgs)
	require.ErrorIs(t, err, ErrRootEffectivity)
	replicaArgs.Shard = 0
	_, err = NewRootNativeReplicaWriter(replicaArgs)
	require.ErrorIs(t, err, ErrRootEffectivity, "missing source")
	replicaArgs.Source = &x54TestOnlyChangingReplicaSource{x54TestOnlyRootSource: source}
	replicaArgs.Boundary = nil
	_, err = NewRootNativeReplicaWriter(replicaArgs)
	require.ErrorIs(t, err, ErrRootEffectivity, "missing native boundary")
}

func TestC2JRootNativeWriterRejectsChangedSelectedCoordinates(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	w, _ := x54RootWriter(t, n.store, source)
	original := rootSelectedCopy(source.selected)
	before, journal := qualSP224State(t, n.store)
	for _, tc := range []struct {
		name   string
		change func(*RootSelectedRecord)
	}{
		{"short transition", func(s *RootSelectedRecord) { s.TransitionID = []byte{1} }},
		{"no shards", func(s *RootSelectedRecord) { s.Shards = nil }},
		{"shard gap", func(s *RootSelectedRecord) { s.Shards = []uint32{0, 2} }},
		{"invalid old roster", func(s *RootSelectedRecord) { s.Old.members = nil }},
		{"invalid successor", func(s *RootSelectedRecord) { s.Target.version = s.Old.version }},
		{"missing prior fence", func(s *RootSelectedRecord) { s.PriorFence = nil }},
		{"changed prior fence", func(s *RootSelectedRecord) { s.PriorFence = []byte("foreign") }},
		{"duplicated phase", func(s *RootSelectedRecord) { s.PhaseBindings[1] = bytes.Clone(s.PhaseBindings[0]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source.selected = rootSelectedCopy(original)
			tc.change(&source.selected)
			_, err := w.selected()
			require.ErrorIs(t, err, ErrRootEffectivity)
			_, err = w.ReadProgress()
			require.ErrorIs(t, err, ErrRootEffectivity)
			require.ErrorIs(t, w.Advance(), ErrRootEffectivity)
		})
	}
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

func TestC2JRootNativeHistoryRefusesCorruptDurableState(t *testing.T) {
	for _, tc := range []struct {
		name         string
		key          func(RootNativeKeys) []byte
		value        []byte
		changeSource bool
	}{
		{"history frame", func(k RootNativeKeys) []byte { return k.History }, []byte("bad frame"), false},
		{"old authority body", func(k RootNativeKeys) []byte { return k.OldVersion }, []byte("bad body"), false},
		{"early target body", func(k RootNativeKeys) []byte { return k.TargetVersion }, []byte("early body"), false},
		{"wrong current", func(k RootNativeKeys) []byte { return k.Current }, []byte("foreign pointer"), false},
		{"wrong fence", func(k RootNativeKeys) []byte { return k.Fence }, []byte("clear too early"), false},
		{"changed phase binding", nil, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newSP222Node(t, core.MetachainShardId, true)
			source, _ := x54TestOnlyRootSelection(t)
			w, boundary := x54RootWriter(t, n.store, source)
			require.NoError(t, w.WriteInitial())
			_, _, err := boundary.Commit()
			require.NoError(t, err)
			w, boundary = x54RootWriter(t, n.store, source)
			require.NoError(t, w.Start())
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			if tc.changeSource {
				source.selected.PhaseBindings[0] = r04TestDigest("changed selected phase")
			} else {
				qualRecordPut(t, n.store, tc.key(source.selected.Keys), tc.value)
				_, err = n.store.Commit()
				require.NoError(t, err)
			}
			before, journal := qualSP224State(t, n.store)
			w, _ = x54RootWriter(t, n.store, source)
			_, err = w.ReadProgress()
			require.ErrorIs(t, err, ErrRootEffectivity)
			require.ErrorIs(t, w.Advance(), ErrRootEffectivity)
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

func TestC2JRootNativeReplicaRefusesCorruptLocalStateAndBudget(t *testing.T) {
	for _, tc := range []struct {
		name        string
		key         func(RootNativeKeys) []byte
		value       []byte
		shortBudget bool
	}{
		{"old body", func(k RootNativeKeys) []byte { return k.OldVersion }, []byte("bad old body"), false},
		{"current pointer", func(k RootNativeKeys) []byte { return k.Current }, []byte("bad current"), false},
		{"early target", func(k RootNativeKeys) []byte { return k.TargetVersion }, []byte("early target"), false},
		{"foreign history", func(k RootNativeKeys) []byte { return k.History }, []byte("foreign phase"), false},
		{"retained work ceiling", nil, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newSP222Node(t, 0, true)
			base, _ := x54TestOnlyRootSelection(t)
			source := &x54TestOnlyAllowReplicaSource{base}
			replica, boundary := x54ReplicaWriter(t, n.store, source, 0)
			require.NoError(t, replica.WriteInitial())
			_, _, err := boundary.Commit()
			require.NoError(t, err)
			if tc.shortBudget {
				base.selected.Bounds.retainedBytes = 1
			} else {
				qualRecordPut(t, n.store, tc.key(base.selected.Keys), tc.value)
				_, err = n.store.Commit()
				require.NoError(t, err)
			}
			before, journal := qualSP224State(t, n.store)
			replica, _ = x54ReplicaWriter(t, n.store, source, 0)
			require.ErrorIs(t, replica.Apply(RootFenceDisseminating), ErrRootEffectivity)
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
	n := newSP222Node(t, 0, true)
	base, _ := x54TestOnlyRootSelection(t)
	source := &x54TestOnlyAllowReplicaSource{base}
	replica, _ := x54ReplicaWriter(t, n.store, source, 0)
	require.ErrorIs(t, replica.Apply(0), ErrRootEffectivity)
	require.ErrorIs(t, replica.Apply(RootFenceTerminal), ErrRootEffectivity)
	boundary, err := NewRollbackContainment(n.store)
	require.NoError(t, err)
	replica, err = NewRootNativeReplicaWriter(ArgsRootNativeReplicaWriter{Accounts: n.store,
		Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), RecordBytes: 4096,
		Boundary: boundary,
		Source:   source, Shard: 3})
	require.NoError(t, err)
	_, err = replica.selected()
	require.ErrorIs(t, err, ErrRootEffectivity, "unselected execution shard")
}

func TestC2JRootNativeInitialAndStartRefuseConflictingState(t *testing.T) {
	t.Run("oversized retained coordinate", func(t *testing.T) {
		n := newSP222Node(t, core.MetachainShardId, true)
		source, _ := x54TestOnlyRootSelection(t)
		source.selected.Bounds.retainedBytes = 1
		qualRecordPut(t, n.store, source.selected.Keys.OldVersion, []byte("foreign retained root"))
		_, err := n.store.Commit()
		require.NoError(t, err)
		before, journal := qualSP224State(t, n.store)
		w, _ := x54RootWriter(t, n.store, source)
		require.ErrorIs(t, w.WriteInitial(), ErrRootEffectivity)
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
	})
	t.Run("occupied initial coordinate", func(t *testing.T) {
		n := newSP222Node(t, core.MetachainShardId, true)
		source, _ := x54TestOnlyRootSelection(t)
		qualRecordPut(t, n.store, source.selected.Keys.OldVersion, []byte("foreign original"))
		_, err := n.store.Commit()
		require.NoError(t, err)
		before, journal := qualSP224State(t, n.store)
		w, _ := x54RootWriter(t, n.store, source)
		require.ErrorIs(t, w.WriteInitial(), ErrRootEffectivity)
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
	})
	t.Run("corrupt predecessor current", func(t *testing.T) {
		n := newSP222Node(t, core.MetachainShardId, true)
		source, _ := x54TestOnlyRootSelection(t)
		w, boundary := x54RootWriter(t, n.store, source)
		require.NoError(t, w.WriteInitial())
		_, _, err := boundary.Commit()
		require.NoError(t, err)
		qualRecordPut(t, n.store, source.selected.Keys.Current, []byte("foreign current"))
		_, err = n.store.Commit()
		require.NoError(t, err)
		before, journal := qualSP224State(t, n.store)
		w, _ = x54RootWriter(t, n.store, source)
		require.ErrorIs(t, w.Start(), ErrRootEffectivity)
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
	})
}

func TestC2JRootNativeHistoryRefusesImpossiblePhaseFields(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func([][]byte)
	}{
		{"unknown phase", func(f [][]byte) { f[2] = []byte{0} }},
		{"future credit before fence", func(f [][]byte) { f[6] = r04TestDigest("unearned credit") }},
		{"wrong current generation", func(f [][]byte) { f[4] = r04U64(99) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newSP222Node(t, core.MetachainShardId, true)
			source, _ := x54TestOnlyRootSelection(t)
			w, boundary := x54RootWriter(t, n.store, source)
			require.NoError(t, w.WriteInitial())
			_, _, err := boundary.Commit()
			require.NoError(t, err)
			w, boundary = x54RootWriter(t, n.store, source)
			require.NoError(t, w.Start())
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			raw := qualRegistryValue(t, n.store, string(source.selected.Keys.History))
			fields, err := w.codec.unframeBatch(true, raw, 11)
			require.NoError(t, err)
			tc.change(fields)
			corrupt, err := w.codec.frameBatch(true, fields...)
			require.NoError(t, err)
			qualRecordPut(t, n.store, source.selected.Keys.History, corrupt)
			_, err = n.store.Commit()
			require.NoError(t, err)
			before, journal := qualSP224State(t, n.store)
			w, _ = x54RootWriter(t, n.store, source)
			_, err = w.ReadProgress()
			require.ErrorIs(t, err, ErrRootEffectivity)
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

func TestC2JRootNativeHistoryRequiresExactRetainedFenceReceipt(t *testing.T) {
	for _, mode := range []string{"short commitment", "missing receipt", "changed receipt", "changed shard", "missing target body"} {
		t.Run(mode, func(t *testing.T) {
			n := newSP222Node(t, core.MetachainShardId, true)
			source, m := x54TestOnlyRootSelection(t)
			old, err := m.version(source.selected.Old)
			require.NoError(t, err)
			target, err := m.version(source.selected.Target)
			require.NoError(t, err)
			w, boundary := x54RootWriter(t, n.store, source)
			require.NoError(t, w.WriteInitial())
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			w, boundary = x54RootWriter(t, n.store, source)
			require.NoError(t, w.Start())
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			source.receipt = RootPhaseReceipt{Phase: RootFenceDisseminating,
				TransitionID: bytes.Clone(source.selected.TransitionID), Lineage: RootDrwaAuthAdmin,
				Old: old.ref.version, Target: target.ref.version,
				Binding: bytes.Clone(source.selected.PhaseBindings[0]), Shards: []uint32{0, 1, 2},
				Commitment: r04TestDigest("retained fence receipt")}
			w, boundary = x54RootWriter(t, n.store, source)
			require.NoError(t, w.Advance())
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			switch mode {
			case "short commitment":
				raw := qualRegistryValue(t, n.store, string(source.selected.Keys.History))
				fields, e := w.codec.unframeBatch(true, raw, 11)
				require.NoError(t, e)
				fields[6] = []byte{1}
				corrupt, e := w.codec.frameBatch(true, fields...)
				require.NoError(t, e)
				qualRecordPut(t, n.store, source.selected.Keys.History, corrupt)
				_, err = n.store.Commit()
				require.NoError(t, err)
			case "missing receipt":
				source.receipt = RootPhaseReceipt{}
			case "changed receipt":
				source.receipt.Commitment = r04TestDigest("foreign retained receipt")
			case "changed shard":
				source.receipt.Shards = []uint32{0, 2, 1}
			case "missing target body":
				qualRecordPut(t, n.store, source.selected.Keys.TargetVersion, nil)
				_, err = n.store.Commit()
				require.NoError(t, err)
			}
			w, _ = x54RootWriter(t, n.store, source)
			_, err = w.ReadProgress()
			require.ErrorIs(t, err, ErrRootEffectivity)
		})
	}
}
