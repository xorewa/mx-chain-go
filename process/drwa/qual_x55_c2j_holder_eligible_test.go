package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestC2JHolderEligibilityCurrent is SYNTHETIC — localnet only; does not
// satisfy any authentic-source requirement (entry 296). It exercises native
// holder semantics with the existing hybrid fixture's programme-1 roster and
// first-FT writer limits; it is not a selected H01-H06 programme. The
// test-only current CEB, original-success and policy owners are named in
// qual_claude_holder_synthetic_test.go. No investor delivery is dispatched.
func TestC2JHolderEligibilityCurrent(t *testing.T) {
	t.Run("current accepted and wrong subject and expiry refused", func(t *testing.T) {
		c := newClaudeHolderWorld(t, 0, true)
		views, ctx := c.bothFinal()
		defer func() { c.clock.End(ctx) }()
		view := views[HolderEligibilityDecision]
		root, journal := qualSP224State(t, c.n.store)
		got, fact := c2jReadEligibleDestination(t, c, ctx, view)
		require.Equal(t, c.w.holder, got.holder)
		c.policy.c01Err = errClaudeHolderRollback
		binding := positionTransferBinding{token: bytes.Clone(view.Token), epoch: view.CEBEpoch, cebHash: bytes.Clone(c.w.ceb.hash)}
		require.ErrorIs(t, c.a.NativeHolderPolicy().verifyCurrentC01DirectProfile(ctx, binding), errClaudeHolderRollback,
			"the selected C01 owner can refuse before delivery")
		c.policy.c01Err = nil
		require.ErrorIs(t, checkGatedDirectDestinationEligibility(got, fact.validUntil+1, fact), errForwardEligibilityFactor,
			"an expired decision cannot supply an investor delivery factor")
		_, _, _, _, err := c.a.NativeHolderPolicy().currentDestinationFactorsForCEB(ctx, view.Token, c.second, view.CEBEpoch, c.w.ceb.hash)
		require.ErrorIs(t, err, ErrHolderDecisionAdmission, "another holder cannot borrow the selected final heads")
		after, at := qualSP224State(t, c.n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	})
	t.Run("revocation and supersession", func(t *testing.T) {
		c := newClaudeHolderWorld(t, 0, true)
		views, ctx := c.bothFinal()
		first := views[HolderEligibilityDecision]
		oldHead, _, err := c.n.imp.Final(first.Key)
		require.NoError(t, err)
		req := c.w.request(1)
		req.Class, req.Holder = first.Class, bytes.Clone(first.Holder)
		req, next, ctx := c.successor(req, first, c.header, ctx)
		defer func() { c.clock.End(ctx) }()
		// SYNTHETIC revoked receipt: mayReceive=false on the new FINAL head.
		req.Body = claudeHolderDecisionBodyFlags(t, c.codec, req, 0, 0, 8000, []byte{1, 1, 0, 0, 0})
		req.Certificate = c.certificate(next, req.Body, 1, ctx)
		draft, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error { return nil })
		require.NoError(t, err)
		priorHistory := c.history.retained[string(next.Key)]
		decision := c.retain(next.Key)
		promotedHistory := c.history.retained[string(next.Key)]
		read := NativeHolderSuccessRead{DecisionEnvelope: bytes.Clone(decision), Association: bytes.Clone(draft.value)}
		c.success.byKey[string(next.Key)] = read
		c.success.read = read
		c.header, ctx = c.promote(ctx)
		// The independent retained source at this header names the version-1
		// predecessor; the version-2 candidate is supplied by promotion.
		c.history.retained[string(next.Key)] = priorHistory
		raw, digest, err := c.n.imp.Final(next.Key)
		require.NoError(t, err)
		authority, err := c.codec.verifyHolderSuccessRead(next.Key, raw, digest,
			promotedHistory.origin, read, c.a.args.Coordinator.SelfId())
		require.NoError(t, err)
		c.success.originByKey[string(next.Key)] = authority
		state, err := c.writer.decision.CurrentHolderFinalState(ctx, next)
		require.NoError(t, err)
		require.EqualValues(t, 2, state.version)
		got, fact := c2jReadEligibleDestinationFact(t, c, ctx, next)
		require.ErrorIs(t, checkGatedDirectDestinationEligibility(got, 20, fact), errForwardEligibilityFactor,
			"the current revoked head refuses investor delivery")
		latest, err := c.a.readCurrentFinalDecision(c.n.imp, ctx, HolderEligibilityDecision, next.Token, next.Holder, next.CEBEpoch)
		require.NoError(t, err)
		crime, err := c.a.readCurrentFinalDecision(c.n.imp, ctx, HolderFinancialCrimeDecision, next.Token, next.Holder, next.CEBEpoch)
		require.NoError(t, err)
		crimeHead, _, err := c.n.imp.Final(views[HolderFinancialCrimeDecision].Key)
		require.NoError(t, err)
		binding := positionTransferBinding{token: bytes.Clone(next.Token), epoch: next.CEBEpoch, cebHash: bytes.Clone(c.w.ceb.hash)}
		r := &nativeHolderFinalFactors{admission: c.a}
		require.ErrorIs(t, r.verifyDirectHolderReadHeads(binding, directHolderHeads{eligibility: oldHead, financialCrime: crimeHead}, latest, crime), ErrHolderDecisionAdmission,
			"the original route must not reuse a superseded eligibility head")
	})
}

func c2jReadEligibleDestination(t *testing.T, c *claudeHolderWorld, ctx *HeaderTimeContext, view HolderDecisionView) (holderFactorIdentity, *holderEligibilityFact) {
	t.Helper()
	p := c.a.NativeHolderPolicy()
	require.NotNil(t, p)
	binding := positionTransferBinding{token: bytes.Clone(view.Token), epoch: view.CEBEpoch, cebHash: bytes.Clone(c.w.ceb.hash)}
	require.NoError(t, p.verifyCurrentC01DirectProfile(ctx, binding), "the selected C01 profile must be current at this exact header")
	state, err := c.writer.decision.CurrentHolderFinalState(ctx, view)
	require.NoError(t, err)
	require.EqualValues(t, 1, state.version)
	raw, digest, err := c.n.imp.Final(view.Key)
	require.NoError(t, err)
	require.NotEmpty(t, raw)
	require.Equal(t, state.commitment, digest, "the selected class names the native FINAL head")
	expected, fact := c2jReadEligibleDestinationFact(t, c, ctx, view)
	require.NoError(t, checkGatedDirectDestinationEligibility(expected, 20, fact), "the current eligibility factor admits this synthetic recipient")
	return expected, fact
}

func c2jReadEligibleDestinationFact(t *testing.T, c *claudeHolderWorld, ctx *HeaderTimeContext, view HolderDecisionView) (holderFactorIdentity, *holderEligibilityFact) {
	t.Helper()
	ok, control, eligibility, crime, err := c.a.NativeHolderPolicy().currentDestinationFactorsForCEB(ctx, view.Token, view.Holder, view.CEBEpoch, c.w.ceb.hash)
	require.NoError(t, err)
	require.True(t, ok)
	require.True(t, eligibility.canonicalFinal)
	require.True(t, crime.canonicalFinal)
	expected := holderFactorIdentity{token: bytes.Clone(view.Token), holder: bytes.Clone(view.Holder), cebEpoch: view.CEBEpoch, holderControlEpoch: control}
	require.NoError(t, checkGatedDirectFinancialCrime(expected, 20, crime))
	return expected, eligibility
}
