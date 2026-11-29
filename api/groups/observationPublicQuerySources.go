package groups

import (
	"encoding/json"

	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/api/shared"
)

// decodePublicObservationResponse reads a successful legacy response shape.
// It is not an authenticity check; the caller establishes the public source.
func decodePublicObservationResponse[T any](wire []byte) (*T, error) {
	var response struct {
		Data  *T                `json:"data"`
		Error string            `json:"error"`
		Code  shared.ReturnCode `json:"code"`
	}
	if json.Unmarshal(wire, &response) != nil || response.Code != shared.ReturnCodeSuccess || response.Error != "" || response.Data == nil {
		return nil, shared.ErrMalformedObservation
	}
	return response.Data, nil
}

// ObservationFragmentsFromPublicTokenListQuery reads the ordinary getAllESDTData
// response. Each legacy map key and its explicitly presented token identity
// remain paired; the response's single blockInfo is retained separately.
// No key suffix is interpreted, empty maps are preserved, and no underlying
// state-root relationship, holder, outcome, or actual producer is asserted.
func ObservationFragmentsFromPublicTokenListQuery(wire []byte) (map[string]*shared.PublicObservationSubject, *shared.PublicObservationProvenance, error) {
	data, err := decodePublicObservationResponse[struct {
		Tokens    map[string]*ESDTNFTTokenData `json:"esdts"`
		BlockInfo *api.BlockInfo               `json:"blockInfo"`
	}](wire)
	if err != nil || data.Tokens == nil || data.BlockInfo == nil {
		return nil, nil, shared.ErrMalformedObservation
	}
	subjects := make(map[string]*shared.PublicObservationSubject, len(data.Tokens))
	for key, token := range data.Tokens {
		subject, subjectErr := token.ObservationSubject()
		if subjectErr != nil || subject == nil {
			return nil, nil, shared.ErrMalformedObservation
		}
		subjects[key] = subject
	}
	provenance, err := shared.ObservationProvenanceFromPublicBlockInfo(data.BlockInfo)
	if err != nil {
		return nil, nil, err
	}
	return subjects, provenance, nil
}

// ObservationSubjectFromPublicTransactionQuery reads the existing getTransaction
// response and copies only the explicitly supplied public transaction hashes.
// Receipt and block details do not identify an R86 outcome, original submission
// association, or as-of state; no such meaning is inferred by this adapter.
func ObservationSubjectFromPublicTransactionQuery(wire []byte) (*shared.PublicObservationSubject, error) {
	data, err := decodePublicObservationResponse[struct {
		Transaction *transaction.ApiTransactionResult `json:"transaction"`
	}](wire)
	if err != nil || data.Transaction == nil {
		return nil, shared.ErrMalformedObservation
	}
	subject, err := shared.ObservationSubjectFromPublicTransaction(data.Transaction)
	if err != nil || subject == nil {
		return nil, shared.ErrMalformedObservation
	}
	return subject, nil
}
