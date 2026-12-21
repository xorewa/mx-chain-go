package drwa

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

// P3-028 (nativeInitialSupplyActionPolicy.go:133), accepting control for
// TestQualClaudeR31P3BindRefusesAuthenticatedOriginalOfAnotherFunction. On
// the same fixture, the same self-addressed original with the exact supply
// arguments and the native parser, naming the permitted supply function,
// binds. Changing only the function name refuses.
func TestQualClaudeR31P3BindAcceptsOnlyTheSupplyFunction(t *testing.T) {
	o := newClaudeR31P3Originals(t)
	payload, raw, pair, _ := o.payload(t)
	policy, err := o.w.ingress.newClassifiedInitialSupplyActionPolicy(nil)
	require.NoError(t, err)
	limits := claudeF09P3Limits()
	arguments := "@" + hex.EncodeToString(raw) + "@" + hex.EncodeToString(pair)

	accepted := []byte(NativeInitialSupplyFunctionName + arguments)
	require.Equal(t, payload, accepted, "the control is the exact supply call data")
	tx, source, _ := o.authenticate(t, o.sender, accepted)
	parsed, parsedArguments, err := o.parser.ParseCallData(string(tx.Data))
	require.NoError(t, err)
	require.Equal(t, NativeInitialSupplyFunctionName, parsed)
	require.Equal(t, [][]byte{raw, pair}, parsedArguments)
	root, journal := qualSP224State(t, o.w.store)
	bound, err := policy.bindInitialSupplyAction(tx, source, o.parser, limits)
	require.NoError(t, err)
	require.NotNil(t, bound)
	require.Equal(t, raw, bound.payload)

	for _, name := range []string{NativeHolderEligibilityFunction, NativeHolderFinancialCrimeFunction} {
		t.Run(name, func(t *testing.T) {
			callData := []byte(name + arguments)
			require.Equal(t, accepted[len(NativeInitialSupplyFunctionName):], callData[len(name):], "only the name differs")
			o.requireUpstreamClass(t, o.sender, callData)
			other, otherSource, _ := o.authenticateUnbound(t, o.sender, callData)
			require.Equal(t, tx.SndAddr, other.SndAddr)
			require.Equal(t, tx.RcvAddr, other.RcvAddr)
			parsed, parsedArguments, e := o.parser.ParseCallData(string(other.Data))
			require.NoError(t, e)
			require.Equal(t, name, parsed)
			require.Equal(t, [][]byte{raw, pair}, parsedArguments)
			refused, e := policy.bindInitialSupplyAction(other, otherSource, o.parser, limits)
			require.ErrorIs(t, e, errSupplyAccounting)
			require.Nil(t, refused)
		})
	}
	again, err := policy.bindInitialSupplyAction(tx, source, o.parser, limits)
	require.NoError(t, err)
	require.Equal(t, raw, again.payload)
	after, afterJournal := qualSP224State(t, o.w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// P3-073 (nativeInitialSupplyActionPolicy.go:267), accepting control for
// TestQualClaudeR31P3FactsKeepHolderFactorRefusal on the combined fixture of
// qual_claude_r31_p3_full_facts_test.go. Before any F07 decision is FINAL the
// registered F07 reader refuses with its sentinel ErrHolderDecisionAdmission.
// Once both decisions are FINAL that refusal disappears and the facts read
// records every factor. Removing only the registered F07 decision class
// makes the facts read, past the plane and B3, return exactly that F07
// sentinel and no facts; restoring it restores the success.
func TestQualClaudeR31P3FactsHolderFactorIsolatesF07(t *testing.T) {
	reached := false
	f := newClaudeR31P3FullFactsWith(t, func(f *claudeR31P3FullFacts) {
		c := f.c
		require.NoError(t, c.a.VerifyLocalHolderEOA(f.origin), "B3")
		// No FINAL F07 pair: the registered native reader refuses with the
		// F07 admission sentinel (holderFinalDecisionReader.go L387-401).
		holderFactors := verifyNativeFirstSupplyHolderFactors(c.a, f.ctx, f.view)
		require.ErrorIs(t, holderFactors, ErrHolderDecisionAdmission)
		f.requireUnchanged(t)
		reached = true
	})
	require.True(t, reached)
	f.requireFull(t)

	c := f.c
	classes := c.n.imp.args.Classes
	decision, registered := classes[HolderDecisionKeyPrefix]
	require.True(t, registered)
	delete(classes, HolderDecisionKeyPrefix)
	// The class check of nativeSupplyCurrentPolicy.go L136-141.
	require.NoError(t, c.a.VerifyLocalHolderEOA(f.origin), "B3")
	before := c.plane.calls
	holderFactors := verifyNativeFirstSupplyHolderFactors(c.a, f.ctx, f.view)
	require.ErrorIs(t, holderFactors, ErrHolderDecisionAdmission)
	holderFactorPlaneReads := c.plane.calls - before
	planeCalls := c.plane.calls
	facts, err := f.reader.nativeFacts(f.ctx, f.view)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Equal(t, holderFactors, err)
	require.NotErrorIs(t, err, ErrEmergencyHead)
	require.Equal(t, nativeInitialSupplyActionFacts{}, facts)
	require.Equal(t, planeCalls+1+holderFactorPlaneReads, c.plane.calls, "the reader passed the plane and reached F07")
	classes[HolderDecisionKeyPrefix] = decision
	f.requireFull(t)
	f.requireUnchanged(t)
}
