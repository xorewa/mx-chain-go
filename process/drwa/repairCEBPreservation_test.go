package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Independent ordinary business observations. These are not encoded CEBs,
// native requests, authority certificates, or repair admission fixtures.
func syntheticRepairBusinessObservation() *cebBody {
	return &cebBody{
		programID: []byte("programme"), token: []byte("ordinary"), tokenType: 1,
		transferMode: []byte("display-mode"), capabilityMatrix: []byte("capability"),
		supplyOrigin: []byte("origin"), supplyOriginShard: 2,
		maxCumulativeIssued: []byte("100"), perNonceCapPolicy: []byte("10"),
		supplyAuthoritySetID: []byte("supply"),
		holderFactorProfile:  []byte("holder"), eligibilityPolicy: []byte("eligibility"),
		financialCrimePolicy: []byte("policy"), travelRule: []byte("rule"),
		authorities: []cebAuthority{{purpose: []byte("purpose"), setID: []byte("authority"),
			version: 2, hash: []byte("label")}},
		authorityBundleHash: []byte("authority-bundle"), tokenAdminRoleBindings: []byte("roles"),
		expectedTokenAdminStateHash: []byte("admin"), administrativeTransferTable: []byte("table"),
		closurePlan: []byte("plan"), windDownMatrix: []byte("wind-down"),
		terminalSemanticsHash: []byte("terminal"),
	}
}

func TestRepairCEBIndependentBusinessObservations(t *testing.T) {
	first := syntheticRepairBusinessObservation()
	business := repairCEBBusinessObservation{
		identity: true, holder: true, authorities: true, cap: true, transfer: true,
		closure: true, capabilities: true, administration: true, supply: true,
	}
	report, err := observeRepairCEBBusiness(first, syntheticRepairBusinessObservation())
	require.NoError(t, err)
	require.Equal(t, business, report)

	cases := []struct {
		name     string
		ordinary func(*cebBody)
		expected func(*repairCEBBusinessObservation)
	}{
		{"identity", func(b *cebBody) { b.programID = []byte("other programme") }, func(x *repairCEBBusinessObservation) { x.identity = false }},
		{"holder observation", func(b *cebBody) { b.eligibilityPolicy = []byte("other policy") }, func(x *repairCEBBusinessObservation) { x.holder = false }},
		{"authorities", func(b *cebBody) { b.authorities[0].version = 3 }, func(x *repairCEBBusinessObservation) { x.authorities = false }},
		{"cap observation", func(b *cebBody) { b.maxCumulativeIssued = []byte("200") }, func(x *repairCEBBusinessObservation) { x.cap = false }},
		{"transfer observation", func(b *cebBody) { b.transferMode = []byte("other mode") }, func(x *repairCEBBusinessObservation) { x.transfer = false }},
		{"closure observation", func(b *cebBody) { b.closurePlan = []byte("other plan") }, func(x *repairCEBBusinessObservation) { x.closure = false }},
		{"capabilities", func(b *cebBody) { b.capabilityMatrix = []byte("other capability description") }, func(x *repairCEBBusinessObservation) { x.capabilities = false }},
		{"administration", func(b *cebBody) { b.tokenAdminRoleBindings = []byte("other roles") }, func(x *repairCEBBusinessObservation) { x.administration = false }},
		{"supply observation", func(b *cebBody) { b.supplyOrigin = []byte("other origin") }, func(x *repairCEBBusinessObservation) { x.supply = false }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			second := syntheticRepairBusinessObservation()
			tc.ordinary(second)
			want := business
			tc.expected(&want)
			got, err := observeRepairCEBBusiness(first, second)
			require.NoError(t, err)
			require.Equal(t, want, got)
		})
	}
	missing, err := observeRepairCEBBusiness(first, nil)
	require.ErrorIs(t, err, errRepairCEBBusinessUnavailable)
	require.Equal(t, repairCEBBusinessObservation{}, missing)
	require.Equal(t, syntheticRepairBusinessObservation(), first)
}
