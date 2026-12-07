package groups

import "github.com/multiversx/mx-chain-go/api/shared"

// ordinarySubmissionAcknowledgement is the existing single-transaction
// handler's successful response data shape. It acknowledges the response
// owner returned this hash, not execution, source acceptance or delivery.
type ordinarySubmissionAcknowledgement struct {
	TxHash string `json:"txHash"`
}

// Keep the legacy envelope exactly unchanged, while giving its original
// response owner and experimental presentation the same typed data.
func ordinarySubmissionAcknowledgementResponse(txHash string) shared.GenericAPIResponse {
	return shared.GenericAPIResponse{
		Data: ordinarySubmissionAcknowledgement{TxHash: txHash},
		Code: shared.ReturnCodeSuccess,
	}
}

// The experimental presentation may consume only the explicit acknowledgement
// shape; the type alone does not establish authenticity or confer authority.
// Adoption of the versioned presentation and its consumers remains separate.
type experimentalSubmissionAcknowledgement = ordinarySubmissionAcknowledgement

// presentExperimentalSubmissionAcknowledgementV1 demonstrates the proposed
// R86 acknowledgement-only presentation for an explicitly supplied receipt.
// It is not connected to any endpoint. Before installation, the receipt
// supplier and its meaning require adoption. The report contains no source
// acceptance, execution, settlement, finality, or completion observation.
func presentExperimentalSubmissionAcknowledgementV1(receipt experimentalSubmissionAcknowledgement, clock shared.ObservationAssemblyClock) (shared.GenericAPIResponse, error) {
	hash := shared.ObservationHash(receipt.TxHash)
	subject := &shared.PublicObservationSubject{TransactionHash: &hash}
	observation := shared.PublicObservation{
		Kind:         "SUBMISSION",
		Availability: shared.ObservationAvailable,
		State:        "ACKNOWLEDGED",
		Subject:      subject,
	}
	return shared.AssembleObservationPresentationV1(clock, shared.ObservationAvailable, subject, []shared.PublicObservation{observation})
}
