package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualF1GatedDirectHolderFactorsAreIndependent(t *testing.T) {
	expected := holderFactorIdentity{token: []byte("TOKEN-abcdef"), holder: bytes.Repeat([]byte{7}, 32), cebEpoch: 1, holderControlEpoch: 3}
	eligible := holderEligibilityFact{identity: expected, canonicalFinal: true,
		mayHold: true, maySend: true, mayReceive: true, validFrom: 10, validUntil: 20}
	cleared := holderFinancialCrimeFact{identity: expected, canonicalFinal: true, cleared: true, clearanceValidUntil: 20}
	requireHold, disposal := true, false
	for _, at := range []uint64{10, 15, 20} {
		require.NoError(t, checkGatedDirectSourceEligibility(expected, at, &requireHold, &eligible))
		require.NoError(t, checkGatedDirectDestinationEligibility(expected, at, &eligible))
		require.NoError(t, checkGatedDirectFinancialCrime(expected, at, &cleared))
	}
	for _, at := range []uint64{9, 21} {
		require.ErrorIs(t, checkGatedDirectSourceEligibility(expected, at, &disposal, &eligible), errForwardEligibilityFactor)
		require.ErrorIs(t, checkGatedDirectDestinationEligibility(expected, at, &eligible), errForwardEligibilityFactor)
	}
	require.ErrorIs(t, checkGatedDirectFinancialCrime(expected, 21, &cleared), errForwardComplianceFactor)
	require.ErrorIs(t, checkGatedDirectSourceEligibility(expected, 15, nil, &eligible), errForwardEligibilityFactor)
	require.ErrorIs(t, checkGatedDirectSourceEligibility(expected, 15, &disposal, nil), errForwardEligibilityFactor)
	require.ErrorIs(t, checkGatedDirectDestinationEligibility(expected, 15, nil), errForwardEligibilityFactor)
	require.ErrorIs(t, checkGatedDirectFinancialCrime(expected, 15, nil), errForwardComplianceFactor)

	for name, change := range map[string]func(*holderEligibilityFact){
		"pending":           func(f *holderEligibilityFact) { f.canonicalFinal = false },
		"another token":     func(f *holderEligibilityFact) { f.identity.token = []byte("OTHER-abcdef") },
		"another holder":    func(f *holderEligibilityFact) { f.identity.holder = bytes.Repeat([]byte{8}, 32) },
		"another CEB":       func(f *holderEligibilityFact) { f.identity.cebEpoch++ },
		"old control epoch": func(f *holderEligibilityFact) { f.identity.holderControlEpoch-- },
	} {
		t.Run(name, func(t *testing.T) {
			fact := eligible
			change(&fact)
			require.ErrorIs(t, checkGatedDirectSourceEligibility(expected, 15, &disposal, &fact), errForwardEligibilityFactor)
			require.ErrorIs(t, checkGatedDirectDestinationEligibility(expected, 15, &fact), errForwardEligibilityFactor)
			compliance := cleared
			compliance.identity, compliance.canonicalFinal = fact.identity, fact.canonicalFinal
			require.ErrorIs(t, checkGatedDirectFinancialCrime(expected, 15, &compliance), errForwardComplianceFactor)
		})
	}
	for name, change := range map[string]func(*holderFactorIdentity){
		"no token":     func(i *holderFactorIdentity) { i.token = nil },
		"short holder": func(i *holderFactorIdentity) { i.holder = i.holder[:31] },
		"no CEB":       func(i *holderFactorIdentity) { i.cebEpoch = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			e := expected
			change(&e)
			f := eligible
			f.identity = e
			require.ErrorIs(t, checkGatedDirectSourceEligibility(e, 15, &disposal, &f), errForwardEligibilityFactor)
		})
	}

	noHold := eligible
	noHold.mayHold = false
	require.NoError(t, checkGatedDirectSourceEligibility(expected, 15, &disposal, &noHold),
		"source disposal requires C2, not C1, unless the current CEB opts in")
	require.ErrorIs(t, checkGatedDirectSourceEligibility(expected, 15, &requireHold, &noHold), errForwardEligibilityFactor)
	require.ErrorIs(t, checkGatedDirectDestinationEligibility(expected, 15, &noHold), errForwardEligibilityFactor)
	noSend := eligible
	noSend.maySend = false
	require.ErrorIs(t, checkGatedDirectSourceEligibility(expected, 15, &disposal, &noSend), errForwardEligibilityFactor)
	require.NoError(t, checkGatedDirectDestinationEligibility(expected, 15, &noSend))
	sendLocked := eligible
	sendLocked.transferLocked = true
	require.ErrorIs(t, checkGatedDirectSourceEligibility(expected, 15, &disposal, &sendLocked), errForwardEligibilityFactor)
	require.NoError(t, checkGatedDirectDestinationEligibility(expected, 15, &sendLocked))
	noReceive := eligible
	noReceive.mayReceive = false
	require.NoError(t, checkGatedDirectSourceEligibility(expected, 15, &disposal, &noReceive))
	require.ErrorIs(t, checkGatedDirectDestinationEligibility(expected, 15, &noReceive), errForwardEligibilityFactor)
	receiveLocked := eligible
	receiveLocked.receiveLocked = true
	require.NoError(t, checkGatedDirectSourceEligibility(expected, 15, &disposal, &receiveLocked))
	require.ErrorIs(t, checkGatedDirectDestinationEligibility(expected, 15, &receiveLocked), errForwardEligibilityFactor)
	notCleared := cleared
	notCleared.cleared = false
	require.ErrorIs(t, checkGatedDirectFinancialCrime(expected, 15, &notCleared), errForwardComplianceFactor)
	require.NoError(t, checkGatedDirectSourceEligibility(expected, 15, &disposal, &eligible),
		"positive eligibility is not financial-crime clearance")
}

// Pure factor-conjunction controls. These observations are inert logical
// fixtures, not a decision record, certificate, or positive native authority.
func TestQualF6GatedDirectHolderPairNeedsBothCurrentHeads(t *testing.T) {
	source := holderFactorIdentity{token: []byte("TOKEN-abcdef"), holder: bytes.Repeat([]byte{7}, 32), cebEpoch: 1, holderControlEpoch: 3}
	destination := holderFactorIdentity{token: source.token, holder: bytes.Repeat([]byte{8}, 32), cebEpoch: source.cebEpoch, holderControlEpoch: 4}
	eligible := func(i holderFactorIdentity) *holderEligibilityFact {
		return &holderEligibilityFact{identity: i, canonicalFinal: true, mayHold: true, maySend: true, mayReceive: true, validFrom: 10, validUntil: 20}
	}
	cleared := func(i holderFactorIdentity) *holderFinancialCrimeFact {
		return &holderFinancialCrimeFact{identity: i, canonicalFinal: true, cleared: true, clearanceValidUntil: 20}
	}
	fresh := func() (*holderEligibilityFact, *holderEligibilityFact, *holderFinancialCrimeFact, *holderFinancialCrimeFact) {
		return eligible(source), eligible(destination), cleared(source), cleared(destination)
	}
	requireHold := true
	for _, at := range []uint64{10, 15, 20} {
		s, d, sc, dc := fresh()
		require.NoError(t, checkGatedDirectHolderPair(source, destination, at, &requireHold, s, d, sc, dc))
	}
	s, d, sc, dc := fresh()
	require.ErrorIs(t, checkGatedDirectHolderPair(source, destination, 15, nil, s, d, sc, dc), errForwardEligibilityFactor)
	for _, tc := range []struct {
		name   string
		s, d   *holderEligibilityFact
		sc, dc *holderFinancialCrimeFact
		want   error
	}{
		{"source eligibility missing", nil, d, sc, dc, errForwardEligibilityFactor},
		{"source financial crime missing", s, d, nil, dc, errForwardComplianceFactor},
		{"destination eligibility missing", s, nil, sc, dc, errForwardEligibilityFactor},
		{"destination financial crime missing", s, d, sc, nil, errForwardComplianceFactor},
		{"source heads cannot serve destination", s, s, sc, dc, errForwardEligibilityFactor},
		{"source clearance cannot serve destination", s, d, sc, sc, errForwardComplianceFactor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, checkGatedDirectHolderPair(source, destination, 15, &requireHold, tc.s, tc.d, tc.sc, tc.dc), tc.want)
		})
	}
	wrong := destination
	wrong.token = []byte("OTHER-abcdef")
	require.ErrorIs(t, checkGatedDirectHolderPair(source, wrong, 15, &requireHold, s, eligible(wrong), sc, cleared(wrong)), errForwardEligibilityFactor)
	wrong = destination
	wrong.cebEpoch++
	require.ErrorIs(t, checkGatedDirectHolderPair(source, wrong, 15, &requireHold, s, eligible(wrong), sc, cleared(wrong)), errForwardEligibilityFactor)
}
