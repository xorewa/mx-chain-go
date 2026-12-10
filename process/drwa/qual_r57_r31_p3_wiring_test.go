package drwa

import (
	"testing"

	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/stretchr/testify/require"
)

// These checks concern only the identity of the local component wiring.
// They never create a transaction or install an operational supplier.
func TestQualR57R31P3IngressComponentIdentity(t *testing.T) {
	w := claudeF09P3NewWorld(t, nil, nil)
	root, journal := qualSP224State(t, w.store)
	require.True(t, w.ingress.belongsTo(w.setup))
	require.False(t, (&nativeFirstSupplyIngress{}).belongsTo(nil))

	t.Run("other setup identity", func(t *testing.T) {
		// Another setup object with identical local coordinates is not the
		// setup instance to which the ingress belongs.
		otherSetup, err := NewSetupShard(w.setup.args)
		require.NoError(t, err)
		args := w.admission.args
		args.Setup = otherSetup
		otherHolder, err := NewHolderDecisionAdmission(args)
		require.NoError(t, err)
		r := &nativeFirstSupplyIngress{setup: w.setup, holder: otherHolder}
		require.False(t, r.belongsTo(otherSetup))
		require.True(t, w.ingress.belongsTo(w.setup))
	})

	t.Run("missing setup codec", func(t *testing.T) {
		// Isolate a partially initialized configuration, without invoking it.
		codec := w.setup.codec
		w.setup.codec = nil
		defer func() { w.setup.codec = codec }()
		require.False(t, w.ingress.belongsTo(w.setup))
		got, err := NewClassifiedNativeInitialSupplyIngress(w.setup, w.admission)
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Nil(t, got)
	})

	otherSetup, err := NewSetupShard(w.setup.args)
	require.NoError(t, err)
	otherStore := qualRegistrationStore(t, 0)
	otherGate := sp238Gate(t, otherStore)
	otherShard := sp238SCoordinator(t, (w.setup.args.Coordinator.SelfId()+1)%3)
	for _, tc := range []struct {
		name   string
		change func(*ArgsHolderDecisionAdmission)
	}{
		{"holder setup", func(a *ArgsHolderDecisionAdmission) { a.Setup = otherSetup }},
		{"holder accounts", func(a *ArgsHolderDecisionAdmission) { a.Accounts = otherStore }},
		{"holder dependencies", func(a *ArgsHolderDecisionAdmission) { a.Dependencies = otherGate }},
		{"holder coordinator", func(a *ArgsHolderDecisionAdmission) { a.Coordinator = otherShard }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A partially assembled holder configuration is not usable.
			// No holder operation is invoked on this deliberately detached copy.
			args := w.admission.args
			tc.change(&args)
			holder := &HolderDecisionAdmission{args: args}
			r := &nativeFirstSupplyIngress{setup: w.setup, holder: holder}
			require.False(t, r.belongsTo(w.setup))
			got, err := NewClassifiedNativeInitialSupplyIngress(w.setup, holder)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Nil(t, got)
		})
	}
	require.True(t, w.ingress.belongsTo(w.setup))
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

func TestQualR57R31P3IngressReadinessAndMissingCoordinates(t *testing.T) {
	w := claudeF09P3NewWorld(t, nil, nil)
	root, journal := qualSP224State(t, w.store)
	// The existing test-only owners refuse every operation; presence is
	// not evidence of actual authority and no positive operation is run.
	resources := &f09ResourceOwner{}
	r := &nativeFirstSupplyIngress{setup: w.setup, holder: w.admission,
		resources: resources, policy: &f6UnavailableSupplyActionPolicy{}, programme: &f09ProgrammeOwner{}}
	require.True(t, r.ready(w.setup))
	require.False(t, w.ingress.ready(w.setup), "product has no installed suppliers")

	otherSetup, err := NewSetupShard(w.setup.args)
	require.NoError(t, err)
	require.False(t, r.ready(otherSetup))
	header := &HeaderTimeContext{}
	auth := &nativeValidation.NativeOriginalSourceAuthorization{}
	for _, tc := range []struct {
		name   string
		change func(*nativeFirstSupplyIngress)
	}{
		{"resources absent", func(x *nativeFirstSupplyIngress) { x.resources = nil }},
		{"policy absent", func(x *nativeFirstSupplyIngress) { x.policy = nil }},
		{"programme absent", func(x *nativeFirstSupplyIngress) { x.programme = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detached := *r
			tc.change(&detached)
			require.False(t, detached.ready(w.setup))
			got, err := detached.InitialSupplyResources(header, auth, [2]int{1, 1})
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, nativeInitialSupplyResources{}, got)
			require.Zero(t, resources.calls)
		})
	}
	for _, tc := range []struct {
		name   string
		header *HeaderTimeContext
		auth   *nativeValidation.NativeOriginalSourceAuthorization
	}{
		{"header absent", nil, auth},
		{"authorization absent", header, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := r.InitialSupplyResources(tc.header, tc.auth, [2]int{1, 1})
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, nativeInitialSupplyResources{}, got)
			require.Zero(t, resources.calls)
		})
	}
	got, err := r.InitialSupplyResources(header, auth, [2]int{1, 1})
	require.ErrorIs(t, err, errF09Probe)
	require.Equal(t, nativeInitialSupplyResources{}, got)
	require.Equal(t, 1, resources.calls)
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
