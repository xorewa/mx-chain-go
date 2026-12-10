package groups

import (
	"encoding/json"
	"math"
	"os"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

// Test supplier for SP2-65's detached Platform presentation only. No native
// outcome/source is admitted, no runtime endpoint is registered, and the
// ordinary public account read bytes remain unchanged.
func TestQualSP265PlatformPublicObservationFixture(t *testing.T) {
	const directory = "testdata/sp265-platform-observation/"
	ordinary, err := os.ReadFile(directory + "ordinary-token.json")
	require.NoError(t, err)
	expected, err := os.ReadFile(directory + "unknown-report.json")
	require.NoError(t, err)
	clock := func() (*time.Time, error) {
		instant := time.Unix(2, 0) // Existing SP2-80 synthetic assembly instant.
		return &instant, nil
	}
	presentation, err := PresentOrdinaryTokenQueryUnknownV1(ordinary, clock)
	require.NoError(t, err)
	wire, err := json.Marshal(presentation)
	require.NoError(t, err)
	require.Equal(t, expected, wire)
	report, err := shared.DecodeObservationPresentationEnvelope(wire)
	require.NoError(t, err)
	require.Equal(t, shared.ObservationUnknown, report.Availability)
	require.Nil(t, report.Observations)

	// Existing first-use supplied-empty fixture: this is not evidence of
	// nonexecution, finality or a native available observation.
	emptyExpected, err := os.ReadFile(directory + "available-empty.json")
	require.NoError(t, err)
	nonce := uint64(math.MaxUint64)
	subject, err := shared.ObservationSubjectFromPublicTokenFields("PUBLIC-12ab34", &nonce)
	require.NoError(t, err)
	empty, err := shared.AssembleObservationPresentationV1(
		func() (*time.Time, error) { return nil, nil },
		shared.ObservationAvailable, subject, []shared.PublicObservation{},
	)
	require.NoError(t, err)
	emptyWire, err := json.Marshal(empty)
	require.NoError(t, err)
	require.Equal(t, emptyExpected, emptyWire)
	emptyReport, err := shared.DecodeObservationPresentationEnvelope(emptyWire)
	require.NoError(t, err)
	require.NotNil(t, emptyReport.Observations)
	require.Empty(t, emptyReport.Observations)
}

// TestQualSP265AllPublicObservationKindLimitations is fixture coverage of the
// public schema enumeration only. It does not synthesize positive outcomes,
// associate these rows with native receipts, or admit a producer.
func TestQualSP265AllPublicObservationKindLimitations(t *testing.T) {
	nonce := uint64(math.MaxUint64)
	subject, err := shared.ObservationSubjectFromPublicTokenFields("PUBLIC-12ab34", &nonce)
	require.NoError(t, err)
	kinds := []shared.ObservationKind{
		"SUBMISSION", "PROVISIONAL_EXECUTION", "CANONICAL_FINALITY", "VALUE_SETTLEMENT",
		"VALUE_RETURN", "ECONOMIC_GAS_REFUND", "SOURCE_COMPLETION", "PREFLIGHT_ADVISORY",
	}
	// Bind the fixture roster to the exact checked-in public schema enum;
	// a newly added kind must not silently drop out of the consumer matrix.
	schemaWire, err := os.ReadFile("../shared/observation-v1.schema.json")
	require.NoError(t, err)
	var schema struct {
		Definitions map[string]struct {
			Enum []shared.ObservationKind `json:"enum"`
		} `json:"$defs"`
	}
	require.NoError(t, json.Unmarshal(schemaWire, &schema))
	require.Equal(t, schema.Definitions["Kind"].Enum, kinds)
	items := make([]shared.PublicObservation, 0, 2*len(kinds))
	for _, kind := range kinds {
		for _, label := range []shared.ObservationAvailability{shared.ObservationUnknown, shared.ObservationUnavailable} {
			items = append(items, shared.PublicObservation{
				Kind: kind, Availability: label, State: shared.ObservationState(label), Subject: subject,
			})
		}
	}
	envelope, err := shared.AssembleObservationPresentationV1(
		func() (*time.Time, error) { return nil, nil }, shared.ObservationAvailable, subject, items,
	)
	require.NoError(t, err)
	wire, err := json.Marshal(envelope)
	require.NoError(t, err)
	golden, err := os.ReadFile("testdata/sp265-platform-observation/all-kind-limitations.json")
	require.NoError(t, err)
	require.Equal(t, golden, wire)
	decoded, err := shared.DecodeObservationPresentationEnvelope(wire)
	require.NoError(t, err)
	require.Equal(t, items, decoded.Observations)
	for _, item := range decoded.Observations {
		require.Nil(t, item.Provenance)
		require.Nil(t, item.FinalityBasis)
		require.Nil(t, item.Values)
		require.Nil(t, item.OriginalValues)
		require.Nil(t, item.GasRefund)
	}
}

// TestQualSP265ReportedDisplaySupplier is a labelled, independently specified
// public DTO fixture. The existing codec/assembler transports supplied display
// labels only. It has no actual outcome, admission, private data or execution.
func TestQualSP265ReportedDisplaySupplier(t *testing.T) {
	golden, err := os.ReadFile("testdata/sp265-platform-observation/reported-display-supplier.json")
	require.NoError(t, err)
	report, err := shared.DecodeObservationPresentationEnvelope(golden)
	require.NoError(t, err)
	require.Len(t, report.Observations, 16)
	want := []shared.ObservationState{
		"ACKNOWLEDGED", "SOURCE_ACCEPTED", "OBSERVED", "FINALIZED", "SETTLED", "GENERATED",
		"IN_TRANSIT", "CREDITED", "REPORTED", "COMPLETED", "ADVISORY", "INDETERMINATE",
		"UNKNOWN", "UNKNOWN", "UNKNOWN", "UNAVAILABLE",
	}
	for i, item := range report.Observations {
		require.Equal(t, want[i], item.State)
	}
	replayed, err := shared.AssembleObservationPresentationV1(
		func() (*time.Time, error) {
			instant := time.UnixMilli(2002) // retained synthetic display assembly instant
			return &instant, nil
		}, report.Availability, report.Subject, report.Observations,
	)
	require.NoError(t, err)
	wire, err := json.Marshal(replayed)
	require.NoError(t, err)
	require.Equal(t, golden, wire)
}
