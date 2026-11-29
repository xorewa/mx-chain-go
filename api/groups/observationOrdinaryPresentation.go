package groups

import "github.com/multiversx/mx-chain-go/api/shared"

// PresentOrdinaryTokenQueryUnknownV1 composes the experimental presentation
// of the subject from an existing ordinary token-query response. It makes the
// absence of an observation source explicit. The paired block information is
// not promoted into provenance for a nonexistent observation. The existing
// ordinary response and its route remain unchanged.
func PresentOrdinaryTokenQueryUnknownV1(wire []byte, clock shared.ObservationAssemblyClock) (shared.GenericAPIResponse, error) {
	subject, _, err := ObservationFragmentsFromPublicTokenQuery(wire)
	if err != nil {
		return shared.GenericAPIResponse{}, err
	}
	return shared.AssembleObservationPresentationV1(clock, shared.ObservationUnknown, subject, nil)
}

// PresentOrdinaryTransactionQueryUnknownV1 composes an experimental subject
// presentation from an existing ordinary transaction-query response. It
// intentionally does not map legacy status, receipts or block coordinates to
// an observation. This is not an endpoint or an admitted source association.
func PresentOrdinaryTransactionQueryUnknownV1(wire []byte, clock shared.ObservationAssemblyClock) (shared.GenericAPIResponse, error) {
	subject, err := ObservationSubjectFromPublicTransactionQuery(wire)
	if err != nil {
		return shared.GenericAPIResponse{}, err
	}
	return shared.AssembleObservationPresentationV1(clock, shared.ObservationUnknown, subject, nil)
}
