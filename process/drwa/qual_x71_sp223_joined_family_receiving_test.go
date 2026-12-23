package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The fixture uses the existing native requalification/recovery writers. Its
// external CEB, authority and canonical-header oracles remain labelled
// synthetic; the phase receiving owner is the installed X39 record owner.
func x71JoinedFamilyHead(t *testing.T, family string) (*qualRequalificationFixture, convergenceTransition) {
	t.Helper()
	var f *qualRequalificationFixture
	var tr *convergenceTransition
	switch family {
	case ConvergenceFamilyCEB:
		f = qualRequalNew(t, 0, "OPEN")
		f.start()
		x39SyntheticIdleRecovery(f)
		snapshot := f.node.store.JournalLen()
		tr, _ = f.phase(ConvergenceFamilyCEB, "CLOSURE_ACK", true)
		require.NoError(t, f.node.store.RevertToSnapshot(snapshot))
	case ConvergenceFamilyContinuation:
		f = qualRequalNew(t, 0, "SETUP_SEALED")
		f.start()
		x39SyntheticIdleRecovery(f)
		f.leg("CLOSED", ConvergenceFamilyCEB, "CLOSURE_ACK")
		f.leg("DRAINED", ConvergenceFamilyCEB, "DRWAQuiescenceAck")
		f.local("PREPARED")
		f.local("CANCELLED")
		snapshot := f.node.store.JournalLen()
		tr, _ = f.phase(ConvergenceFamilyContinuation, "cancellation-fence", true)
		require.NoError(t, f.node.store.RevertToSnapshot(snapshot))
	case ConvergenceFamilyRebindFence, ConvergenceFamilyRecoveryCEB:
		r := newQualRecovery(t, "OPEN", scopedPA)
		r.startRecovery()
		if family == ConvergenceFamilyRecoveryCEB {
			for _, next := range []string{"CLOSED", "DRAINED", "PREPARED"} {
				prior, receipt := r.phaseRecovery(next, false)
				require.NoError(t, r.p.advance(r.ctx, r.genesis.body.token, r.action, next, receipt, qualRequalEvidence(), prior))
			}
		}
		f = r.qualRequalificationFixture
		snapshot := f.node.store.JournalLen()
		if family == ConvergenceFamilyRebindFence {
			tr, _ = r.phaseRecovery("CLOSED", true)
		} else {
			tr, _ = r.phaseRecovery("READY", true)
		}
		require.NoError(t, f.node.store.RevertToSnapshot(snapshot))
	default:
		t.Fatalf("no installed native head fixture for %s", family)
	}
	return f, *tr
}

func x71JoinedReceivingWorld(t *testing.T, f *qualRequalificationFixture, family string) (*sp223World, *NativeConvergenceRecordOwner) {
	t.Helper()
	w := sp223New(t, sp223Ample())
	budget := w.value(sp223BudgetKey)
	w.store, w.hasher = f.node.store, f.node.codec.hasher
	qualRecordPut(t, w.store, []byte(sp223BudgetKey), budget)
	_, err := w.store.Commit()
	require.NoError(t, err)
	owner, err := NewNativeConvergenceRecordOwner(family, f.owner.gate, 3)
	require.NoError(t, err)
	x71NativeReceivingWorld(t, w, map[string]ConvergenceFamilyOwner{family: owner})
	require.True(t, w.host.HasFamilyOwner(family))
	return w, owner
}

// Four joined families have native heads that can authorize an ACK now. Two
// independent metachain stores receive the same S/H/M/B item with different
// node-local caches. The original synthetic-host matrix remains as a separate
// format diagnostic; only this test uses the X39 installed family producers.
func TestQualX71SP223JoinedNativeFamilyReceivingAndRecovery(t *testing.T) {
	for _, family := range []string{ConvergenceFamilyCEB, ConvergenceFamilyContinuation, ConvergenceFamilyRecoveryCEB, ConvergenceFamilyRebindFence} {
		t.Run(family, func(t *testing.T) {
			fa, first := x71JoinedFamilyHead(t, family)
			fb, second := x71JoinedFamilyHead(t, family)
			a, _ := x71JoinedReceivingWorld(t, fa, family)
			b, _ := x71JoinedReceivingWorld(t, fb, family)
			_, err := a.store.Commit()
			require.NoError(t, err)
			_, err = b.store.Commit()
			require.NoError(t, err)
			binding := a.binding(first)
			require.Equal(t, binding, b.binding(second))
			before := a.root()
			require.Equal(t, before, b.root())
			require.NoError(t, a.records.create(first))
			require.NoError(t, b.records.create(second))
			require.Equal(t, a.root(), b.root())
			acks := sp223Acks(t, 11, binding)
			a.host.cache.nodes["unproven-local"] = []byte("not an S/H/M/B item")
			for node, w := range []*sp223World{a, b} {
				tr := []convergenceTransition{first, second}[node]
				w.enter(acks[0])
				require.NoError(t, w.records.acknowledge(tr, 0, acks[0].origin, acks[0].evidence(t, binding)))
			}
			require.Equal(t, a.root(), b.root())
			require.NotContains(t, a.host.cache.nodes, "unproven-local")
			a.enter(acks[1])
			missing := acks[1].witness(t, binding)
			missing.Account.AccountProof = nil
			root := a.root()
			require.Error(t, a.records.acknowledge(first, 1, acks[1].origin, sp223Evidence(t, missing)))
			require.Equal(t, root, a.root())
			entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			go func() {
				done <- a.records.boundary.Execute(func() (*vmcommon.VMOutput, error) {
					close(entered)
					<-release
					return nil, nil
				})
			}()
			<-entered
			err = a.records.acknowledge(first, 1, acks[1].origin, acks[1].evidence(t, binding))
			close(release)
			require.ErrorIs(t, err, ErrExecutionBusy)
			require.NoError(t, <-done)
			require.Equal(t, root, a.root())
			for node, w := range []*sp223World{a, b} {
				tr := []convergenceTransition{first, second}[node]
				for _, ack := range acks[1:] {
					w.enter(ack)
					require.NoError(t, w.records.acknowledge(tr, ack.shard, ack.origin, ack.evidence(t, binding)))
				}
				require.NoError(t, w.records.complete(tr))
			}
			terminal := a.root()
			require.Equal(t, terminal, b.root())
			for node, w := range []*sp223World{a, b} {
				tr := []convergenceTransition{first, second}[node]
				w.restart()
				owner, err := NewNativeConvergenceRecordOwner(family, []*qualRequalificationFixture{fa, fb}[node].owner.gate, 3)
				require.NoError(t, err)
				x71NativeReceivingWorld(t, w, map[string]ConvergenceFamilyOwner{family: owner})
				w.enter(acks[0])
				require.NoError(t, w.records.acknowledge(tr, 0, acks[0].origin, acks[0].evidence(t, binding)))
				require.Equal(t, terminal, w.root())
			}
			require.NoError(t, a.store.RecreateTrie(holders.NewDefaultRootHashesHolder(before)))
			owner, err := NewNativeConvergenceRecordOwner(family, fa.owner.gate, 3)
			require.NoError(t, err)
			x71NativeReceivingWorld(t, a, map[string]ConvergenceFamilyOwner{family: owner})
			a.enter(acks[0])
			require.Error(t, a.records.acknowledge(first, 0, acks[0].origin, acks[0].evidence(t, binding)))
			require.Equal(t, before, a.root())
			require.NoError(t, a.records.create(first))
			for _, ack := range acks {
				a.enter(ack)
				require.NoError(t, a.records.acknowledge(first, ack.shard, ack.origin, ack.evidence(t, binding)))
			}
			require.NoError(t, a.records.complete(first))
			require.True(t, bytes.Equal(terminal, a.root()))
		})
	}
}

// The root and retirement slots are installed, yet their selected native
// writer/reader is not conjured by the slot. They must refuse before state.
func TestQualX71SP223JoinedRootAndRetirementRequireNativeSource(t *testing.T) {
	for _, family := range []string{ConvergenceFamilyRoot, ConvergenceFamilyRetirement} {
		t.Run(family, func(t *testing.T) {
			f := qualRequalNew(t, 0, "OPEN")
			w, owner := x71JoinedReceivingWorld(t, f, family)
			if family == ConvergenceFamilyRoot {
				require.Nil(t, owner.root)
			} else {
				require.Nil(t, owner.retirement)
			}
			tr := w.transition(family, map[string]string{ConvergenceFamilyRoot: "ROOT_FENCE_ACK", ConvergenceFamilyRetirement: "WIND_DOWN_SEALED"}[family], 200, false)
			w.denied("missing selected native producer", func() error { return w.records.create(tr) })
			firstPhase := map[string]string{ConvergenceFamilyRoot: "ROOT_FENCE_ACK", ConvergenceFamilyRetirement: "TERMINAL_ATTESTATION"}[family]
			source, err := w.host.NativePhaseSource(family, firstPhase)
			require.NoError(t, err)
			_, err = source.phaseTransition(tr.token)
			require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
		})
	}
}

func TestQualX71JoinedNativePhaseSourcesMatchSelectedHeads(t *testing.T) {
	for _, family := range []string{ConvergenceFamilyCEB, ConvergenceFamilyContinuation, ConvergenceFamilyRecoveryCEB, ConvergenceFamilyRebindFence} {
		t.Run(family, func(t *testing.T) {
			f, selected := x71JoinedFamilyHead(t, family)
			w, _ := x71JoinedReceivingWorld(t, f, family)
			source, err := w.host.NativePhaseSource(family, string(selected.context.phase))
			require.NoError(t, err)
			actual, err := source.phaseTransition(selected.token)
			require.NoError(t, err)
			require.Equal(t, selected, actual)
			_, err = source.phaseTransition([]byte("OTHER-abcdef"))
			require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
		})
	}
}

func TestQualX71NativePhaseSourceSelectionAndBinding(t *testing.T) {
	var absent *ConvergenceHost
	_, err := absent.NativePhaseSource(ConvergenceFamilyCEB, "CLOSURE_ACK")
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	for _, family := range []string{ConvergenceFamilyCEB, ConvergenceFamilyContinuation,
		ConvergenceFamilyRecoveryCEB, ConvergenceFamilyRebindFence, ConvergenceFamilyRoot, ConvergenceFamilyRetirement} {
		f, _ := x71JoinedFamilyHead(t, ConvergenceFamilyCEB)
		w, _ := x71JoinedReceivingWorld(t, f, family)
		_, err = w.host.NativePhaseSource(family, "unselected-phase")
		require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	}
	f, tr := x71JoinedFamilyHead(t, ConvergenceFamilyCEB)
	w, _ := x71JoinedReceivingWorld(t, f, ConvergenceFamilyCEB)
	delete(w.host.args.Owners, ConvergenceFamilyCEB)
	_, err = w.host.NativePhaseSource(ConvergenceFamilyCEB, "CLOSURE_ACK")
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)

	binding, err := decodeConvergenceBinding(w.records.codec, w.binding(tr))
	require.NoError(t, err)
	actual, err := nativeTransitionFromBinding(binding)
	require.NoError(t, err)
	require.Equal(t, tr, actual)
	_, err = nativeTransitionFromBinding(nil)
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	binding.Lineage = nil
	_, err = nativeTransitionFromBinding(binding)
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
}
