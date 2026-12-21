package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// r57Missing is a missing trie node of this node's store with the R57 cause.
func r57Missing() error {
	return core.NewGetNodeFromDBErrWithKey([]byte("k"), errors.New("TEST ONLY R57 native read unavailable"), "labelled synthetic store")
}

// requireR57Deterministic: the public content refusal, never node-local.
func requireR57Deterministic(t *testing.T, err, sentinel error, msgAndArgs ...interface{}) {
	t.Helper()
	require.ErrorIs(t, err, sentinel, msgAndArgs...)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution, msgAndArgs...)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), msgAndArgs...)
}

// Round 57 OPEN site 1: ReadVerifiedRootEffectivity keeps the class of its
// selection, lineage and context reads.
func TestQualR57ReadVerifiedRootEffectivityKeepsReadClass(t *testing.T) {
	r, s, _, done := r57NativeRootFixture(t, 0, false, RootDrwaAuthAdmin, 0)
	defer done()
	token, ceb := []byte("fixture-token"), r04TestDigest("fixture ceb")
	s.lineages = []RootLineage{RootDrwaAuthAdmin}
	_, err := r.ReadVerifiedRootEffectivity(token, 1, ceb)
	require.NoError(t, err)
	// The lineage selection's own read fault.
	s.err = r57Missing()
	_, err = r.ReadVerifiedRootEffectivity(token, 1, ceb)
	requireR57NodeLocal(t, err, "selection read")
	s.err = nil
	// Every read and account load of the native store in turn.
	store := r.prior.codec.state.accounts.(*qualNativeStore)
	qualR57EveryPositionNodeLocal(t, store, func() error {
		_, e := r.ReadVerifiedRootEffectivity(token, 1, ceb)
		return e
	}, "ReadVerifiedRootEffectivity")
	// Content controls stay the deterministic refusal.
	s.err = errors.New("labelled source refusal")
	_, err = r.ReadVerifiedRootEffectivity(token, 1, ceb)
	requireR57Deterministic(t, err, ErrRootEffectivity)
	s.err = nil
	s.lineages = []RootLineage{RootDrwaAuthAdmin, RootDrwaAuthAdmin}
	_, err = r.ReadVerifiedRootEffectivity(token, 1, ceb)
	requireR57Deterministic(t, err, ErrRootEffectivity)
}

// r57RetainedSourceClasses checks acquireRetainedRegistrationSource with the
// selected account's reads faulted (Round 57 OPEN site 2).
func r57RetainedSourceClasses(t *testing.T, witness *RegistrationAckWitnessService, token []byte, selected selectedRegistrationAck) {
	t.Helper()
	faulty := selected
	store := &sp238FaultStore{failure: r57Missing()}
	faulty.account = &sp238FaultAccount{UserAccountHandler: selected.account, store: store}
	_, _, err := witness.acquireRetainedRegistrationSource(token, faulty)
	require.NoError(t, err)
	reads := store.reads
	require.Greater(t, reads, 0)
	for n := 1; n <= reads; n++ {
		store.reads, store.failRead = 0, n
		_, _, err = witness.acquireRetainedRegistrationSource(token, faulty)
		requireR57NodeLocal(t, err, "retained source read %d of %d", n, reads)
	}
	pending := vm.DRWAWorkPending(errors.New("TEST ONLY R57 retained source pending"))
	store.failure = pending
	for n := 1; n <= reads; n++ {
		store.reads, store.failRead = 0, n
		_, _, err = witness.acquireRetainedRegistrationSource(token, faulty)
		require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err), "pending read %d", n)
		require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
		require.ErrorContains(t, err, "TEST ONLY R57 retained source pending")
		require.NotErrorIs(t, err, ErrRegistrationAckUnavailable)
	}
	store.reads, store.failRead = 0, 0
	_, _, err = witness.acquireRetainedRegistrationSource(token, faulty)
	require.NoError(t, err)
	// No candidate on content grounds: the deterministic refusal.
	_, _, err = witness.acquireRetainedRegistrationSource([]byte("TEST-000000"), selected)
	requireR57Deterministic(t, err, ErrRegistrationAckUnavailable)
	// A retained header record of this node that fails its own digest is
	// this node's record fault, never the content refusal.
	original := witness.retention
	witness.retention = &r57CorruptHeaderRetention{RegistrationAckSourceRetention: original.(RegistrationAckSourceRetention)}
	_, _, err = witness.acquireRetainedRegistrationSource(token, selected)
	witness.retention = original
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	_, _, err = witness.acquireRetainedRegistrationSource(token, selected)
	require.NoError(t, err)
}

// r57CorruptHeaderRetention changes the bytes of each retained header record
// so that it no longer matches its own hash.
type r57CorruptHeaderRetention struct {
	RegistrationAckSourceRetention
}

func (r *r57CorruptHeaderRetention) RegistrationAckSourceRecords(ref RegistrationAckReferenceSnapshot) ([]RegistrationAckRecordSnapshot, error) {
	records, err := r.RegistrationAckSourceRetention.RegistrationAckSourceRecords(ref)
	out := make([]RegistrationAckRecordSnapshot, len(records))
	for i, record := range records {
		out[i] = record
		if record.Unit == dataRetriever.BlockHeaderUnit {
			out[i].Record = append(bytes.Clone(record.Record), 0)
		}
	}
	return out, err
}

// The worst class across candidates: node-local over pending over refusal.
func TestQualR57RegistrationAckWorstClass(t *testing.T) {
	pending := vm.DRWAWorkPending(errors.New("TEST ONLY R57 first pending"))
	later := vm.DRWAWorkPending(errors.New("TEST ONLY R57 later pending"))
	refusal := ErrRegistrationAckUnavailable
	require.Nil(t, registrationAckWorstClass(nil, refusal))
	require.Equal(t, pending, registrationAckWorstClass(nil, pending))
	require.Equal(t, pending, registrationAckWorstClass(pending, later))
	require.Equal(t, pending, registrationAckWorstClass(pending, refusal))
}

// qualR57FaultUntilSuccess injects a missing trie node at read 1, 2, ... of
// a state-changing call: each faulted attempt must give the node-local class
// and cause, and the first attempt whose fault is not reached must succeed.
// It replaces the caller's healthy call, so it runs it exactly once.
func qualR57FaultUntilSuccess(t *testing.T, store *qualNativeStore, call func() error, label string) int {
	t.Helper()
	fault, restore := sp238Faulted(store, r57Missing())
	defer restore()
	for n := 1; ; n++ {
		fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, n, 0
		err := call()
		if fault.reads < n {
			require.NoError(t, err, "%s: healthy after %d faulted reads", label, n-1)
			require.Greater(t, n, 1, "%s: no read reached", label)
			return n - 1
		}
		requireR57NodeLocal(t, err, "%s fault at read %d", label, n)
	}
}

// r57RerunMissing reruns operation with a missing trie node at the same read
// (or account load) position that a generic store fault loop just failed:
// the result must carry the node-local class and the injected cause.
func r57RerunMissing(t *testing.T, fault *sp238FaultStore, loads bool, at int, operation func() error, label string) {
	t.Helper()
	failure := fault.failure
	fault.failure = r57Missing()
	fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, at, 0
	if loads {
		fault.failRead, fault.failLoad = 0, at
	}
	err := operation()
	fault.failRead, fault.failLoad = 0, 0
	fault.failure = failure
	requireR57NodeLocal(t, err, "%s: missing trie node at %d (loads %v)", label, at, loads)
}

// D01 current effectivity (d01EnrollmentAssessment.go): every read of this
// node's state keeps its class; a changed statement stays the refusal.
func TestQualR57D01CurrentEffectivityReadClass(t *testing.T) {
	w, b, statement := qualClaudeR31D01CurrentWorld(t)
	evidence := []byte("claude r31 test-only currentization evidence")
	require.NoError(t, w.owner.VerifyD01CurrentEffectivity(w.ctx, b, statement, evidence))
	qualR57EveryPositionNodeLocal(t, w.store, func() error {
		return w.owner.VerifyD01CurrentEffectivity(w.ctx, b, statement, evidence)
	}, "D01 current effectivity")
	requireR57Deterministic(t, w.owner.VerifyD01CurrentEffectivity(w.ctx, b, statement[:len(statement)-1], evidence), errD01Enrollment)
}

// qualR57EveryPositionAdapter is qualR57EveryPositionNodeLocal for a call
// that takes the accounts adapter as its argument.
func qualR57EveryPositionAdapter(t *testing.T, base state.AccountsAdapter, call func(state.AccountsAdapter) error, label string) {
	t.Helper()
	fault := &sp238FaultStore{AccountsAdapter: base, failure: r57Missing()}
	require.NoError(t, call(fault), label)
	reads, loads := fault.reads, fault.loads
	require.Greater(t, reads+loads, 0, label)
	for n := 1; n <= reads+loads; n++ {
		fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, 0, 0
		if n <= reads {
			fault.failRead = n
		} else {
			fault.failLoad = n - reads
		}
		requireR57NodeLocal(t, call(fault), "%s fault position %d of %d reads + %d loads", label, n, reads, loads)
	}
}

// LifecycleSeal.VerifyAdminEffect (lifecycleSeal.go): a setup readiness read
// fault of this node keeps its class; a readiness the state does not allow
// stays the deterministic refusal.
func TestQualR57LifecycleSealSetupReadinessKeepsClass(t *testing.T) {
	s := sp232ShardNew(t, 1)
	sp237Put(t, s, sp232Token, 2, "SETUP")
	gate, _ := sp226Gate(t, s.store)
	seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: s.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: s.f.reader.accounts.args.Hasher, Shard: 1, Shards: 3, RecordBytes: 4096, Dependencies: gate})
	require.NoError(t, err)
	readiness := &sp237Readiness{}
	require.NoError(t, seal.SetSetupReadiness(readiness))
	effect := AdminEffect{TokenID: []byte(sp232Token), Binding: "CURRENT_CEB", Epoch: 2}
	require.NoError(t, seal.VerifyAdminEffect(effect))
	readiness.err = r57Missing()
	requireR57NodeLocal(t, seal.VerifyAdminEffect(effect), "setup readiness read")
	readiness.err = errors.New("TEST ONLY R57 setup readiness not canonical")
	err = seal.VerifyAdminEffect(effect)
	require.Error(t, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
}
