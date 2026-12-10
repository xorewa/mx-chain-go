package groups

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

// The existing ordinary native owner and real HTTP endpoint supply only
// ordinary DATA. The experimental adapter is invoked explicitly in this
// in-process qualification, not installed as a production receiving route.
func TestQualSP280ReceivingSourceContract(t *testing.T) {
	wire, hash, original := qualR24NativeLogReadback(t)
	before := bytes.Clone(wire)
	subjects, err := ObservationSubjectsFromPublicSCRQuery(wire)
	require.NoError(t, err)
	require.Len(t, subjects, 1)
	require.Equal(t, &shared.PublicObservationSubject{TransactionHash: observationTestHash(hash), OriginalTransactionHash: observationTestHash(original)}, subjects[0])
	report, err := shared.AssembleObservationReportV1(shared.ObservationUnknown, subjects[0], nil, nil)
	require.NoError(t, err)
	require.Equal(t, shared.ObservationReportV1{
		SchemaVersion: "drwa-observation-v1", Availability: "UNKNOWN",
		Subject: &shared.PublicObservationSubject{TransactionHash: observationTestHash(hash), OriginalTransactionHash: observationTestHash(original)},
	}, report)
	require.Equal(t, before, wire)
	// Unavailable response is not proof of an empty result set.
	bad, err := json.Marshal(shared.GenericAPIResponse{Code: shared.ReturnCodeInternalError, Error: "ordinary unavailable"})
	require.NoError(t, err)
	subjects, err = ObservationSubjectsFromPublicSCRQuery(bad)
	require.ErrorIs(t, err, shared.ErrMalformedObservation)
	require.Nil(t, subjects)
}
