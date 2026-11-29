package groups

import "github.com/multiversx/mx-chain-go/api/shared"

// experimentalSubmissionAcknowledgement mirrors the public acknowledgement
// data shape, not a generic successful API response. It is a proposed input
// from the submission response owner; its type alone does not establish source
// identity or confer authority.
type experimentalSubmissionAcknowledgement struct {
	TxHash string `json:"txHash"`
}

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
