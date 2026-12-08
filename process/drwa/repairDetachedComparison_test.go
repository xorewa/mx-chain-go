package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// These independently labelled display observations are never encoded or
// submitted to a processor. Part A 7227–7233 and 11169 require an independent
// expected comparison, not authorization by agreement of observations.
func TestRepairDetachedBusinessComparisonDimensions(t *testing.T) {
	first := syntheticRepairBusinessObservation()
	all := repairCEBBusinessObservation{true, true, true, true, true, true, true, true, true}
	cases := []struct {
		name   string
		change func(*cebBody)
		expect func(*repairCEBBusinessObservation)
	}{
		{"token label", func(b *cebBody) { b.token = []byte("distinct display label") }, func(x *repairCEBBusinessObservation) { x.identity = false }},
		{"type label", func(b *cebBody) { b.tokenType = 2 }, func(x *repairCEBBusinessObservation) { x.identity = false }},
		{"holder factor label", func(b *cebBody) { b.holderFactorProfile = []byte("other display factor") }, func(x *repairCEBBusinessObservation) { x.holder = false }},
		{"financial crime label", func(b *cebBody) { b.financialCrimePolicy = []byte("other display policy") }, func(x *repairCEBBusinessObservation) { x.holder = false }},
		{"travel rule label", func(b *cebBody) { b.travelRule = []byte("other display rule") }, func(x *repairCEBBusinessObservation) { x.holder = false }},
		{"bundle label", func(b *cebBody) { b.authorityBundleHash = []byte("other bundle label") }, func(x *repairCEBBusinessObservation) { x.authorities = false }},
		{"supply set label", func(b *cebBody) { b.supplyAuthoritySetID = []byte("other supply label") }, func(x *repairCEBBusinessObservation) { x.authorities = false }},
		{"nonce budget label", func(b *cebBody) { b.perNonceCapPolicy = []byte("other cap label") }, func(x *repairCEBBusinessObservation) { x.cap = false }},
		{"transfer table label", func(b *cebBody) { b.administrativeTransferTable = []byte("other table label") }, func(x *repairCEBBusinessObservation) { x.transfer = false }},
		{"wind down label", func(b *cebBody) { b.windDownMatrix = []byte("other wind down label") }, func(x *repairCEBBusinessObservation) { x.closure = false }},
		{"terminal label", func(b *cebBody) { b.terminalSemanticsHash = []byte("other terminal label") }, func(x *repairCEBBusinessObservation) { x.closure = false }},
		{"terminal flag observation", func(b *cebBody) { b.terminalBurnWithoutOriginSignature = !b.terminalBurnWithoutOriginSignature }, func(x *repairCEBBusinessObservation) { x.closure = false }},
		{"admin state label", func(b *cebBody) { b.expectedTokenAdminStateHash = []byte("other admin observation") }, func(x *repairCEBBusinessObservation) { x.administration = false }},
		{"shard observation", func(b *cebBody) { b.supplyOriginShard = 1 }, func(x *repairCEBBusinessObservation) { x.supply = false }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			second := syntheticRepairBusinessObservation()
			tc.change(second)
			want := all
			tc.expect(&want)
			got, err := observeRepairCEBBusiness(first, second)
			require.NoError(t, err)
			require.Equal(t, want, got)
			reverse, err := observeRepairCEBBusiness(second, first)
			require.NoError(t, err)
			require.Equal(t, want, reverse)
			require.Equal(t, syntheticRepairBusinessObservation(), first)
		})
	}
	got, err := observeRepairCEBBusiness(nil, first)
	require.ErrorIs(t, err, errRepairCEBBusinessUnavailable)
	require.Zero(t, got)
}

func TestRepairDetachedRepresentationComparisonDimensions(t *testing.T) {
	first := syntheticRepairBusinessObservation()
	first.epoch = 10
	first.metadataSchemaIDs = []byte("schema label")
	first.gasProfile = []byte("gas label")
	first.commitments = []byte("commitment label")
	for _, tc := range []struct {
		name   string
		change func(*cebBody)
		expect func(*repairCEBRepresentationObservation)
	}{
		{"epoch", func(b *cebBody) { b.epoch = 11 }, func(x *repairCEBRepresentationObservation) { x.epoch = false }},
		{"schema label", func(b *cebBody) { b.metadataSchemaIDs = []byte("different schema label") }, func(x *repairCEBRepresentationObservation) { x.metadataSchema = false }},
		{"gas label", func(b *cebBody) { b.gasProfile = []byte("different gas label") }, func(x *repairCEBRepresentationObservation) { x.gasProfile = false }},
		{"commitment label", func(b *cebBody) { b.commitments = []byte("different commitment label") }, func(x *repairCEBRepresentationObservation) { x.commitments = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			second := syntheticRepairBusinessObservation()
			second.epoch, second.metadataSchemaIDs = 10, []byte("schema label")
			second.gasProfile, second.commitments = []byte("gas label"), []byte("commitment label")
			tc.change(second)
			want := repairCEBRepresentationObservation{
				business: repairCEBBusinessObservation{true, true, true, true, true, true, true, true, true},
				epoch:    true, metadataSchema: true, gasProfile: true, commitments: true,
				manifest:   repairReferenceObservation{1, 1, 1},
				references: repairReferenceObservation{2, 2, 2},
			}
			tc.expect(&want)
			got, err := observeRepairCEBRepresentation(first, second)
			require.NoError(t, err)
			require.Equal(t, want, got)
		})
	}
}

func TestRepairDetachedReferenceComparisonDimensions(t *testing.T) {
	// Four independent data labels; none is an authenticated reference.
	for _, tc := range []struct {
		name   string
		change func(*LocalDependencyReference)
	}{
		{"kind", func(r *LocalDependencyReference) { r.Kind = []byte("another kind") }},
		{"identity", func(r *LocalDependencyReference) { r.ID = []byte("another identity") }},
		{"version", func(r *LocalDependencyReference) { r.Version = []byte("another version") }},
		{"material", func(r *LocalDependencyReference) { r.Hash = []byte("another material") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := LocalDependencyReference{Kind: []byte("kind"), ID: []byte("name"), Version: []byte("version"), Hash: []byte("material")}
			b := a
			tc.change(&b)
			require.Equal(t, repairReferenceObservation{1, 1, 0}, observeRepairReferenceOccurrences([]LocalDependencyReference{a}, []LocalDependencyReference{b}))
			require.Equal(t, repairReferenceObservation{1, 1, 0}, observeRepairReferenceOccurrences([]LocalDependencyReference{b}, []LocalDependencyReference{a}))
		})
	}
}
