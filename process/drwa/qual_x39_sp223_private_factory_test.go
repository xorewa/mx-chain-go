package drwa

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func x39SyntheticPrivateInputs(t *testing.T, supplier *x15SyntheticInception,
	recovery *x15SyntheticRecovery) *NativePrivateProducerInputs {
	t.Helper()
	host := supplier.reader.gas.host.(*protectedAdmissionHost)
	facts := supplier.qualRequalificationHost
	roots := supplier.reader.host.(*nativeRequalificationHost).roots
	return &NativePrivateProducerInputs{
		C7RawSHA256: sha256.Sum256([]byte("SYNTHETIC-TEST private producer pin")),
		SelectedC7: NativePrivateProducerBinding{TokenID: []byte("SYNTHETIC-TEST token"), IntentID: []byte("SYNTHETIC-TEST intent"),
			CEBHash:     []byte("SYNTHETIC-TEST CEB"),
			RosterSetID: "SYNTHETIC-TEST roster"},
		ProtectedGASHost: host.inner, ProtectedProgrammeScopes: host.scopes,
		ProtectedAuthorityReader: host.reader, ProtectedAuthorityMembers: host.limits.members,
		ProtectedAuthorityProofs: host.limits.proofs, ProtectedAuthorityBytes: host.limits.bytes,
		ProtectedAuthorityLife: host.limits.lifetime, ProtectedRetainedBytes: host.retainedBytes,
		RequalificationClass: supplier.reader.class, RequalificationVerifier: supplier,
		RequalificationReservation: facts, Plane: facts, Roots: roots, RecoveryHost: recovery,
		RecoveryPAClass:          supplier.reader.recovery.classes.pa,
		RecoveryPRClass:          supplier.reader.recovery.classes.pr,
		RecoveryBothClass:        supplier.reader.recovery.classes.both,
		ProgrammeAdminPurpose:    supplier.reader.recovery.purposes[scopedPA],
		ProgrammeRecoveryPurpose: supplier.reader.recovery.purposes[scopedPR],
		InceptionEvidence:        supplier, MaxRootLineages: 4, MaxRootLineageBytes: 64,
	}
}

// SYNTHETIC-TEST: use X15's already-qualified paired-head component inputs.
// This constructs the production graph on the original lease boundary; it
// does not admit a C7 bundle, an authentic P07/P11 source or any operation.
func TestQualX39SP223PrivateFactoryBuildsLinkedGraph(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
		x15SeedInception(e, accounts, false)
	}})
	args := e.args
	args.RequireNativeInception = true
	old, supplier, recovery := x15BindSyntheticInception(e, &args)
	old.setup.args.Coordinator = args.Coordinator
	entry, err := NewActivationIngress(args)
	require.NoError(t, err)
	inputs := x39SyntheticPrivateInputs(t, supplier, recovery)
	require.NoError(t, inputs.validate())
	lease, err := NewNativePrivateProducerLease(old.setup, entry, e.r.w.store, e.r.w.hook, inputs)
	require.NoError(t, err)
	before := e.r.w.store.JournalLen()
	fence, evidence, err := lease(e.r.w.candidate.writer.boundary)
	require.NoError(t, err)
	require.Same(t, supplier, evidence)
	require.Equal(t, before, e.r.w.store.JournalLen(), "factory construction must not write candidate state")
	owner := fence.reader.(*requalificationRecords)
	require.NotSame(t, supplier.reader, owner)
	require.Same(t, owner, owner.recovery.requal)
	require.Same(t, owner, owner.gas.requalification)
	require.Same(t, owner.recovery, owner.gas.recovery)
	_, protected := owner.gas.host.(*protectedAdmissionHost)
	require.True(t, protected)
	require.Same(t, e.r.w.candidate.writer.boundary, owner.current.boundary)

	inputs.RequalificationClass[0] ^= 1
	require.False(t, bytes.Equal(inputs.RequalificationClass, owner.class), "selected bytes are detached from the caller")
}

func TestQualX39SP223PrivateFactoryNamesMissingInputs(t *testing.T) {
	_, err := NewNativePrivateProducerLease(nil, nil, nil, nil, nil)
	require.ErrorContains(t, err, "input package missing")
	require.ErrorIs(t, err, ErrNativePrivateProducerInputs)
	// Every named premise is tested on an otherwise complete synthetic package.
	e := sp238EntryNew(t, &sp238Entry{seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
		x15SeedInception(e, accounts, false)
	}})
	args := e.args
	args.RequireNativeInception = true
	old, supplier, recovery := x15BindSyntheticInception(e, &args)
	old.setup.args.Coordinator = args.Coordinator
	entry, err := NewActivationIngress(args)
	require.NoError(t, err)
	baseline := x39SyntheticPrivateInputs(t, supplier, recovery)
	for _, tc := range []struct {
		name string
		edit func(*NativePrivateProducerInputs)
	}{
		{"selected C7 raw bundle pin", func(v *NativePrivateProducerInputs) { v.C7RawSHA256 = [32]byte{} }},
		{"independently selected C7 token, intent, CEB and roster", func(v *NativePrivateProducerInputs) { v.SelectedC7.RosterSetID = "" }},
		{"protected GAS host", func(v *NativePrivateProducerInputs) { v.ProtectedGASHost = nil }},
		{"protected programme scopes", func(v *NativePrivateProducerInputs) { v.ProtectedProgrammeScopes = nil }},
		{"protected authority reader", func(v *NativePrivateProducerInputs) { v.ProtectedAuthorityReader = nil }},
		{"P07 transition verifier", func(v *NativePrivateProducerInputs) { v.RequalificationVerifier = nil }},
		{"P07 reservation owner", func(v *NativePrivateProducerInputs) { v.RequalificationReservation = nil }},
		{"native plane reader", func(v *NativePrivateProducerInputs) { v.Plane = nil }},
		{"native rooted effectivity reader", func(v *NativePrivateProducerInputs) { v.Roots = nil }},
		{"typed native rooted effectivity", func(v *NativePrivateProducerInputs) {
			v.Roots = v.Roots.(*x15SyntheticRoots).qualR41RequalificationRoots
		}},
		{"P11 recovery verifier", func(v *NativePrivateProducerInputs) { v.RecoveryHost = nil }},
		{"same-token inception evidence", func(v *NativePrivateProducerInputs) { v.InceptionEvidence = nil }},
		{"protected retained byte share", func(v *NativePrivateProducerInputs) { v.ProtectedRetainedBytes = 0 }},
		{"P07 class", func(v *NativePrivateProducerInputs) { v.RequalificationClass = nil }},
		{"P11 PA class", func(v *NativePrivateProducerInputs) { v.RecoveryPAClass = nil }},
		{"P11 PR class", func(v *NativePrivateProducerInputs) { v.RecoveryPRClass = nil }},
		{"P11 combined class", func(v *NativePrivateProducerInputs) { v.RecoveryBothClass = nil }},
		{"programme administration purpose", func(v *NativePrivateProducerInputs) { v.ProgrammeAdminPurpose = nil }},
		{"programme recovery purpose", func(v *NativePrivateProducerInputs) { v.ProgrammeRecoveryPurpose = nil }},
		{"root lineage bounds", func(v *NativePrivateProducerInputs) { v.MaxRootLineages = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := baseline.Clone()
			tc.edit(v)
			_, err := NewNativePrivateProducerLease(old.setup, entry, e.r.w.store, e.r.w.hook, v)
			require.ErrorIs(t, err, ErrNativePrivateProducerInputs)
			require.ErrorContains(t, err, tc.name)
		})
	}
}

func TestX39A2012PrivateSelectionFirstConsumerRefusesForeignTuple(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
		x15SeedInception(e, accounts, false)
	}})
	args := e.args
	args.RequireNativeInception = true
	old, supplier, recovery := x15BindSyntheticInception(e, &args)
	old.setup.args.Coordinator = args.Coordinator
	entry, err := NewActivationIngress(args)
	require.NoError(t, err)
	inputs := x39SyntheticPrivateInputs(t, supplier, recovery)
	lease, err := NewNativePrivateProducerLease(old.setup, entry, e.r.w.store, e.r.w.hook, inputs)
	require.NoError(t, err)
	inception, err := NewLeaseNativeSetupInception(old.setup, lease)
	require.NoError(t, err)
	require.NoError(t, inception.BindPrivateSelection(inputs.SelectedC7))
	require.ErrorIs(t, inception.BindPrivateSelection(inputs.SelectedC7), ErrNativeC7Binding)
	_, err = inception.ReadNativeC7CurrentHeads(e.r.w.candidate.writer.boundary, e.r.w.store,
		[]byte("SYNTHETIC-TEST foreign token"), inputs.SelectedC7.CEBHash)
	require.ErrorIs(t, err, ErrNativeC7Binding)
	_, err = inception.ReadNativeC7CurrentRoster(e.r.w.candidate.writer.boundary, e.r.w.store,
		inputs.SelectedC7.TokenID, inputs.SelectedC7.CEBHash, []byte("PR"), []byte("foreign set"), 0, bytes.Repeat([]byte{1}, 32))
	require.ErrorIs(t, err, ErrNativeC7Binding)
	_, err = inception.ReadNativeC7CurrentRoster(e.r.w.candidate.writer.boundary, e.r.w.store,
		inputs.SelectedC7.TokenID, inputs.SelectedC7.CEBHash, []byte("PR"), []byte(inputs.SelectedC7.RosterSetID), 1, bytes.Repeat([]byte{1}, 32))
	require.ErrorIs(t, err, ErrNativeC7Binding)
}

func TestX39A2012ActivationRefusesForeignSelectedIntentBeforeWrite(t *testing.T) {
	var inception *NativeSetupInception
	e := sp238EntryNew(t, &sp238Entry{
		seed: func(e *sp238Entry, accounts state.AccountsAdapter) { x15SeedInception(e, accounts, false) },
		entryArgs: func(e *sp238Entry, args *ArgsActivationIngress) {
			args.RequireNativeInception = true
			inception, _, _ = x15BindSyntheticInception(e, args)
			require.NoError(t, inception.BindPrivateSelection(NativePrivateProducerBinding{
				TokenID: bytes.Clone(e.token), IntentID: []byte("SYNTHETIC-TEST foreign intent"),
				CEBHash: bytes.Clone(e.ceb.hash), RosterSetID: "SYNTHETIC-TEST roster"}))
		},
	})
	activation, err := NewActivationIngress(e.args)
	require.NoError(t, err)
	require.NoError(t, activation.BindNativeInception(inception))
	var entryErr error
	e.r.w.candidate.operations.run[vm.DRWAActivationFunction] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
		out, runErr := activation.Operation()(call)
		entryErr = runErr
		return out, runErr
	}
	code, _ := e.r.run()
	require.NotEqual(t, vmcommon.Ok, code)
	require.ErrorIs(t, entryErr, ErrNativeC7Binding)
	require.Empty(t, e.value(append([]byte(currentLocalPointerPrefix), qualRecordFrame(e.token)...)))
}

// SYNTHETIC TEST-ONLY: each refusal uses the same selected package and native
// lease boundary as the positive graph, without publishing any owner or state.
func TestX58R50PrivateProducerLeaseRefusesUnlinkedGraph(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
		x15SeedInception(e, accounts, false)
	}})
	args := e.args
	args.RequireNativeInception = true
	old, supplier, recovery := x15BindSyntheticInception(e, &args)
	old.setup.args.Coordinator = args.Coordinator
	entry, err := NewActivationIngress(args)
	require.NoError(t, err)
	inputs := x39SyntheticPrivateInputs(t, supplier, recovery)
	root, err := e.r.w.store.RootHash()
	require.NoError(t, err)
	journal := e.r.w.store.JournalLen()
	refused := func(v *NativePrivateProducerInputs, boundary *RollbackContainment) {
		t.Helper()
		lease, makeErr := NewNativePrivateProducerLease(old.setup, entry, e.r.w.store, e.r.w.hook, v)
		require.NoError(t, makeErr)
		fence, evidence, leaseErr := lease(boundary)
		require.ErrorIs(t, leaseErr, ErrNativePrivateProducerInputs)
		require.Nil(t, fence)
		require.Nil(t, evidence)
		actual, rootErr := e.r.w.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, actual)
		require.Equal(t, journal, e.r.w.store.JournalLen())
	}
	_, err = NewNativePrivateProducerLease(nil, entry, e.r.w.store, e.r.w.hook, inputs)
	require.ErrorIs(t, err, ErrNativePrivateProducerInputs)
	refused(inputs, nil)
	v := inputs.Clone()
	v.RequalificationClass = []byte("TEST-ONLY/uncommitted-class")
	refused(v, e.r.w.candidate.writer.boundary)
	v = inputs.Clone()
	v.RecoveryPRClass = bytes.Clone(v.RecoveryPAClass)
	refused(v, e.r.w.candidate.writer.boundary)
	v = inputs.Clone()
	v.ProgrammeRecoveryPurpose = bytes.Clone(v.ProgrammeAdminPurpose)
	refused(v, e.r.w.candidate.writer.boundary)
	coordinator := old.setup.args.Coordinator
	old.setup.args.Coordinator = nil
	refused(inputs, e.r.w.candidate.writer.boundary)
	old.setup.args.Coordinator = coordinator
}
