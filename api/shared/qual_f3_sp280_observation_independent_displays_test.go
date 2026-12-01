package shared

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/stretchr/testify/require"
)

// Each member is an independently supplied display fixture. These labels are
// not native observations or finality receipts. Assembly must preserve the
// source-specific values and limitations without deriving one kind from
// another, even when all the subjects refer to the same transaction.
func TestQualF3SP280IndependentObservationDisplaySnapshot(t *testing.T) {
	transactionHash := ObservationHash(strings.Repeat("15", 32))
	subject := &PublicObservationSubject{TransactionHash: &transactionHash}
	block := &api.Block{Hash: strings.Repeat("26", 32), Nonce: 9007199254740993, Round: 9007199254740994, Shard: 1}
	provenance, err := ObservationProvenanceFromSuppliedAsOfBlock(block)
	require.NoError(t, err)
	provenance.ProducerID = observationTestPtr(ObservationPublicLabel("fixture-public-read"))
	provenance.ProducerVersion = observationTestPtr(ObservationPublicLabel("fixture-version"))
	provenance.ObservedAtMs = observationTestPtr(ObservationUnixMs("1001"))
	provenance.ExecutionObjectHash = observationTestPtr(transactionHash)
	provenance.ExecutionShard = observationTestPtr(uint32(1))
	finalityBasis := &PublicObservationFinalityBasis{
		MembershipKind:  "BLOCK_MINIBLOCK_TRANSACTION",
		BlockHash:       observationTestPtr(ObservationHash(strings.Repeat("37", 32))),
		BlockNonce:      observationTestPtr(ObservationUInt64("92")),
		BlockRound:      observationTestPtr(ObservationUInt64("93")),
		BlockShard:      observationTestPtr(uint32(2)),
		MiniblockHash:   observationTestPtr(ObservationHash(strings.Repeat("48", 32))),
		TransactionHash: observationTestPtr(transactionHash),
	}
	observations := []PublicObservation{
		{Kind: "SUBMISSION", Availability: ObservationAvailable, State: "ACKNOWLEDGED", Subject: subject},
		{Kind: "PROVISIONAL_EXECUTION", Availability: ObservationAvailable, State: "OBSERVED", Subject: subject, Provenance: provenance},
		{Kind: "CANONICAL_FINALITY", Availability: ObservationAvailable, State: "FINALIZED", Subject: subject, FinalityBasis: finalityBasis},
		{Kind: "VALUE_SETTLEMENT", Availability: ObservationStale, State: "UNKNOWN", Subject: subject},
		{Kind: "VALUE_RETURN", Availability: ObservationUnavailable, State: "UNAVAILABLE", Subject: subject},
		{Kind: "ECONOMIC_GAS_REFUND", Availability: ObservationAvailable, State: "REPORTED", Subject: subject,
			GasRefund: &PublicObservationGasRefund{
				GasUnits: observationTestPtr(ObservationUInt("0")), GasUnit: observationTestPtr(ObservationUnit("GAS_UNIT")),
				PresentationClass: "INFORMATIONAL",
			}},
		{Kind: "SOURCE_COMPLETION", Availability: ObservationUnknown, State: "UNKNOWN", Subject: subject},
	}
	at := time.UnixMilli(2002)
	report, err := AssembleObservationReportV1(ObservationAvailable, subject, observations, &at)
	require.NoError(t, err)
	require.Equal(t, ObservationVersionV1, report.SchemaVersion)
	require.Equal(t, ObservationUnixMs("2002"), *report.ReportedAtMs)

	// Input-owned DTOs can be updated after assembly. Already published
	// snapshots must remain independent of the input and of each other.
	block.Nonce = 1
	*provenance.ObservedAtMs = "9000"
	*finalityBasis.BlockNonce = "999"
	transactionHash = ObservationHash(strings.Repeat("59", 32))

	wire, err := EncodeObservationReport(report)
	require.NoError(t, err)
	envelope, err := ObservationPresentationEnvelope(report)
	require.NoError(t, err)
	encodedEnvelope, err := json.Marshal(envelope)
	require.NoError(t, err)
	decoded, err := DecodeObservationPresentationEnvelope(encodedEnvelope)
	require.NoError(t, err)
	require.Equal(t, report, decoded)
	decodedWire, err := EncodeObservationReport(decoded)
	require.NoError(t, err)
	require.Equal(t, wire, decodedWire)

	require.Len(t, decoded.Observations, 7)
	wantKinds := []ObservationKind{"SUBMISSION", "PROVISIONAL_EXECUTION", "CANONICAL_FINALITY", "VALUE_SETTLEMENT", "VALUE_RETURN", "ECONOMIC_GAS_REFUND", "SOURCE_COMPLETION"}
	wantStates := []ObservationState{"ACKNOWLEDGED", "OBSERVED", "FINALIZED", "UNKNOWN", "UNAVAILABLE", "REPORTED", "UNKNOWN"}
	wantAvailability := []ObservationAvailability{ObservationAvailable, ObservationAvailable, ObservationAvailable, ObservationStale, ObservationUnavailable, ObservationAvailable, ObservationUnknown}
	for i, item := range decoded.Observations {
		require.Equal(t, wantKinds[i], item.Kind)
		require.Equal(t, wantStates[i], item.State)
		require.Equal(t, wantAvailability[i], item.Availability)
		require.Equal(t, ObservationHash(strings.Repeat("15", 32)), *item.Subject.TransactionHash)
		if i != 1 {
			require.Nil(t, item.Provenance)
		}
		if i != 2 {
			require.Nil(t, item.FinalityBasis)
		}
		if i != 5 {
			require.Nil(t, item.GasRefund)
		}
		require.Nil(t, item.Values)
		require.Nil(t, item.OriginalValues)
	}
	actualProvenance := decoded.Observations[1].Provenance
	require.Equal(t, ObservationUInt64("9007199254740993"), *actualProvenance.AsOfBlockNonce)
	require.Equal(t, ObservationUInt64("9007199254740994"), *actualProvenance.AsOfBlockRound)
	require.Equal(t, ObservationUnixMs("1001"), *actualProvenance.ObservedAtMs)
	require.Equal(t, ObservationUInt64("92"), *decoded.Observations[2].FinalityBasis.BlockNonce)
	require.Equal(t, ObservationUInt("0"), *decoded.Observations[5].GasRefund.GasUnits)
	require.Nil(t, decoded.Observations[5].GasRefund.AmountAtomic)
}
