package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// P3-002 (nativeInitialSupplyIngress.go:122). An ingress that has no Setup,
// checked against no Setup, is refused cleanly at every entry that checks
// its ownership: construction, ready, the classified policy's attachment
// and the bound action's read. Each call must return its exact refusal
// without a panic (the style of qual_r24_r31_d01_nil_refusal_test.go).
func TestQualClaudeR31P3IngressWithoutSetupRefusesCleanly(t *testing.T) {
	w := claudeF09P3NewWorld(t, nil, nil)
	root, journal := qualSP224State(t, w.store)
	require.True(t, w.ingress.belongsTo(w.setup), "control: the product ingress belongs to its Setup")

	for _, holder := range []*HolderDecisionAdmission{nil, w.admission} {
		var (
			ingress *nativeFirstSupplyIngress
			err     error
		)
		require.NotPanics(t, func() { ingress, err = NewClassifiedNativeInitialSupplyIngress(nil, holder) },
			"constructing without a Setup must return a clean refusal")
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Nil(t, ingress)
	}

	empty := &nativeFirstSupplyIngress{}
	var belongs, ready, attached bool
	require.NotPanics(t, func() { belongs = empty.belongsTo(nil) }, "belongsTo(nil) must refuse cleanly")
	require.False(t, belongs)
	require.NotPanics(t, func() { ready = empty.ready(nil) }, "ready(nil) must refuse cleanly")
	require.False(t, ready)

	owner := &nativeInitialSupplyActionPolicy{ingress: empty}
	require.NotPanics(t, func() { attached = owner.attached() }, "an ingress without Setup is not attached")
	require.False(t, attached)
	body, _ := claudeF09P3Action(w, 20)
	bound := &nativeInitialSupplyBoundAction{owner: owner, body: body, digest: w.ceb.hash}
	var (
		policy supplyActionPolicy
		err    error
	)
	require.NotPanics(t, func() { policy, err = bound.ReadSupplyAction(&HeaderTimeContext{}, w.view(), bound.digest) },
		"reading through an ingress without Setup must return a clean refusal")
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, supplyActionPolicy{}, policy)

	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// P3-067 (nativeInitialSupplyActionPolicy.go:247). When the current CEB of
// the view's token is not available, the facts reader and the bound action's
// read return the exact accounting refusal without a panic and with no
// facts. Control: the world's own token has a current CEB with the bound
// digest.
func TestQualClaudeR31P3UnavailableCurrentRefusesCleanly(t *testing.T) {
	w := claudeF09P3NewWorld(t, nil, nil)
	root, journal := qualSP224State(t, w.store)
	w.admission.nativeCurrent = &holderNativeCurrentControl{setup: w.setup}
	defer func() { w.admission.nativeCurrent = nil }()
	owner := &nativeInitialSupplyActionPolicy{ingress: w.ingress}
	require.True(t, owner.attached())
	current, _, err := w.setup.args.Dependencies.verifiedCurrentEpoch(w.view().token, w.view().cebEpoch)
	require.NoError(t, err, "control: the world's own token has a current CEB")
	require.Equal(t, w.ceb.hash, current.hash)

	unavailable := []byte("OTHER-abcdef") // labelled synthetic token with no CEB
	_, _, err = w.setup.args.Dependencies.verifiedCurrentEpoch(unavailable, w.view().cebEpoch)
	require.Error(t, err)

	view := w.view()
	view.token = unavailable
	var facts nativeInitialSupplyActionFacts
	require.NotPanics(t, func() { facts, err = owner.nativeFacts(&HeaderTimeContext{}, view) },
		"an unavailable current CEB must be refused cleanly")
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, nativeInitialSupplyActionFacts{}, facts)

	body, _ := claudeF09P3Action(w, 20)
	body.token = unavailable
	bound := &nativeInitialSupplyBoundAction{owner: owner, body: body, digest: w.ceb.hash}
	require.True(t, bound.matchesView(view))
	var policy supplyActionPolicy
	require.NotPanics(t, func() { policy, err = bound.ReadSupplyAction(&HeaderTimeContext{}, view, bound.digest) },
		"the bound read of an unavailable current CEB must be refused cleanly")
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, supplyActionPolicy{}, policy)

	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
