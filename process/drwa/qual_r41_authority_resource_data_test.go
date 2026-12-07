package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// Detached request DATA ownership, including the newer predecessor field.
// These ordinary document labels do not represent a native nonce, certificate,
// appointment or authenticated request. No planning or execution is invoked.
func TestQualR41ConstitutionDetachedRequestData(t *testing.T) {
	original := scopedAuthorityRequest{
		use: scopedDecisionWriter, phase: scopedDirect, purpose: scopedCDA,
		domain: []byte("document domain"), scope: []byte("document scope"),
		subject: []byte("document subject"), action: []byte("document action"),
		owner: []byte("document owner"), digest: []byte("document digest"),
		nonce: []byte("document predecessor"),
	}
	first := original.clone()
	second := original.clone()
	require.Equal(t, original, first)
	require.Equal(t, original, second)
	want := original.clone()
	for _, item := range [][]byte{original.domain, original.scope, original.subject,
		original.action, original.owner, original.digest, original.nonce,
		first.domain, first.scope, first.subject, first.action, first.owner,
		first.digest, first.nonce} {
		clear(item)
	}
	require.Equal(t, want, second)
	require.Equal(t, want, second.clone())
	require.Nil(t, (scopedAuthorityRequest{}).clone().nonce)
}

// D03 footprint is a descriptive observation of one aggregate, not two
// separate stores or an admitted capacity. Examine several representative
// ordinary snapshot partitions with the independently encoded Batch sizes.
func TestQualR41GovernedActionFootprintSnapshots(t *testing.T) {
	for _, counts := range [][2]int{{4, 4}, {8, 4}, {10, 10}, {16, 8}} {
		ordinary, protected := counts[0], counts[1]
		full := qualSP228EncodedLength(t, ordinary, protected, 32)
		report, ok := measureGovernedActionCapacity(uint64(ordinary+protected), uint64(ordinary), uint64(protected), 32, full)
		require.True(t, ok)
		require.Equal(t, qualSP228EncodedLength(t, 0, 0, 32), report.emptyBytes)
		require.Equal(t, qualSP228EncodedLength(t, ordinary, 0, 32), report.ordinaryOnlyBytes)
		require.Equal(t, qualSP228EncodedLength(t, 0, protected, 32), report.protectedOnlyBytes)
		require.Equal(t, full, report.totalBytes)
		require.Equal(t, report, func() governedActionCapacityFootprint {
			again, fits := measureGovernedActionCapacity(uint64(ordinary+protected), uint64(ordinary), uint64(protected), 32, full)
			require.True(t, fits)
			return again
		}())
	}
}

// D07 accounting over a small sequence of opaque documents with ample
// fictional limits. Each readback is detached arithmetic, not a registration,
// admission, retained record or chosen resource schedule.
func TestQualR41RetainedUsageDocumentSequence(t *testing.T) {
	limits := scopedAdmissionLimits{records: 10, retainedBytes: 200, newRecordsPerEpoch: 10, recordBytes: 50}
	initial := retainedUsage{}
	usage := initial
	ids := []string{"document-a", "document-b", "document-c"}
	documents := [][]byte{[]byte("alpha"), []byte("beta"), []byte("gamma")}
	var expectedBytes uint64
	for i, doc := range documents {
		prev := usage
		next, err := chargeRetainedUsage(usage, limits, uint64(len(ids[i])), 0, uint64(len(doc)), false)
		require.NoError(t, err)
		require.Equal(t, prev, usage)
		expectedBytes += uint64(len(ids[i]) + len(doc))
		require.Equal(t, retainedUsage{count: uint64(i + 1), size: expectedBytes, rate: uint64(i + 1)}, next)
		usage = next
	}
	replacement := bytes.Clone(documents[0])
	next, err := chargeRetainedUsage(usage, limits, uint64(len(ids[0])), uint64(len(documents[0])), uint64(len(replacement)), false)
	require.NoError(t, err)
	require.Equal(t, usage, next)
	require.Equal(t, retainedUsage{}, initial)
}

// Diagnostic sizing validates the presence of the local reporting dimensions
// independently of any admission or action. An incomplete measurement has
// no reported footprint.
func TestQualR41CapacityReportIncompleteDimensions(t *testing.T) {
	const width = 32
	required := qualSP228EncodedLength(t, 2, 2, width)
	require.True(t, governedActionCapacityFits(4, width, required))
	require.False(t, governedActionCapacityFits(0, width, required))
	require.False(t, governedActionCapacityFits(4, width, required-1))
	got, ok := governedActionAggregateEncodedBytes(4, 0, required)
	require.False(t, ok)
	require.Zero(t, got)
}
