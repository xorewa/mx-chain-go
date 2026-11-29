package shared

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestQualSP280ExperimentalPresentationExplicitProducerMetadata(t *testing.T) {
	// This is an explicitly associated synthetic public presentation fixture,
	// not application build metadata or an actual observation producer receipt.
	id := ObservationPublicLabel("fixture-source")
	version := ObservationPublicLabel("fixture-v1")
	commit := ObservationPublicLabel("fixture-revision")
	observedAt := ObservationUnixMs("1234")
	observations := []PublicObservation{
		{Kind: "PREFLIGHT_ADVISORY", Availability: ObservationUnknown, State: "UNKNOWN", Provenance: &PublicObservationProvenance{
			ProducerID: &id, ProducerVersion: &version, ProducerCommitID: &commit, ObservedAtMs: &observedAt,
		}},
		{Kind: "PREFLIGHT_ADVISORY", Availability: ObservationUnknown, State: "UNKNOWN"},
	}
	calls := 0
	clock := func() (*time.Time, error) {
		calls++
		instant := time.Unix(5, 678000000)
		return &instant, nil
	}
	envelope, err := AssembleObservationPresentationV1(clock, ObservationAvailable, nil, observations)
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	require.Equal(t, ReturnCodeSuccess, envelope.Code)
	wire := envelope.Data.(json.RawMessage)
	require.JSONEq(t, `{
		"schemaVersion":"drwa-observation-v1","availability":"AVAILABLE","subject":null,
		"observations":[{
			"observationRef":null,"kind":"PREFLIGHT_ADVISORY","availability":"UNKNOWN","state":"UNKNOWN","subject":null,
			"provenance":{"producerId":"fixture-source","producerVersion":"fixture-v1","producerCommitId":"fixture-revision",
				"basisRef":null,"executionObjectHash":null,"executionShard":null,"asOfBlockHash":null,"asOfBlockNonce":null,
				"asOfBlockRound":null,"asOfShard":null,"observedAtMs":"1234"},
			"finalityBasis":null,"values":null,"originalValues":null,"gasRefund":null
		},{
			"observationRef":null,"kind":"PREFLIGHT_ADVISORY","availability":"UNKNOWN","state":"UNKNOWN","subject":null,
			"provenance":null,"finalityBasis":null,"values":null,"originalValues":null,"gasRefund":null
		}],"reportedAtMs":"5678"
	}`, string(wire))
	decoded, err := DecodeObservationReport(wire)
	require.NoError(t, err)
	require.Equal(t, observations, decoded.Observations)
	require.Equal(t, ObservationUnixMs("5678"), *decoded.ReportedAtMs)
	require.Equal(t, ObservationUnixMs("1234"), *observations[0].Provenance.ObservedAtMs)
	require.Nil(t, observations[1].Provenance)
}
