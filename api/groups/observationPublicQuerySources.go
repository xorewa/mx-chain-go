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
		Error *string           `json:"error"`
		Code  shared.ReturnCode `json:"code"`
	}
	// GenericAPIResponse always emits its error member, even when empty.
	// Absence is not an explicitly successful legacy response.
	if json.Unmarshal(wire, &response) != nil || response.Code != shared.ReturnCodeSuccess ||
		response.Error == nil || *response.Error != "" || response.Data == nil {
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
	data, err := decodePublicObservationResponse[ordinaryTransactionQueryResponse](wire)
	if err != nil || data.Transaction == nil {
		return nil, shared.ErrMalformedObservation
	}
	subject, err := shared.ObservationSubjectFromPublicTransaction(data.Transaction)
	if err != nil || subject == nil {
		return nil, shared.ErrMalformedObservation
	}
	return subject, nil
}

// ObservationSubjectsFromPublicTransactionResultsQuery reads the native SCR
// rows already included in an ordinary transaction-query response. The native
// DTO omits an empty or unavailable list on its legacy wire; omitted or null
// data does not establish a known empty list. Each available row supplies its
// own explicit hashes, without association to the parent or an outcome.
func ObservationSubjectsFromPublicTransactionResultsQuery(wire []byte) ([]*shared.PublicObservationSubject, error) {
	data, err := decodePublicObservationResponse[ordinaryTransactionQueryResponse](wire)
	if err != nil || data.Transaction == nil {
		return nil, shared.ErrMalformedObservation
	}
	return observationSubjectsFromPublicSCRResults(data.Transaction.SmartContractResults)
}

// ObservationSubjectsFromPublicSCRQuery reads the existing ordinary result-list
// response. It preserves producer order, multiplicity and an explicit empty
// list. Each row supplies only its own presented identities. Neither the
// query association nor any receipt, refund marker or amount proves an R86
// outcome, and no result row is promoted into a finality or completion fact.
func ObservationSubjectsFromPublicSCRQuery(wire []byte) ([]*shared.PublicObservationSubject, error) {
	data, err := decodePublicObservationResponse[ordinarySCRQueryResponse](wire)
	if err != nil {
		return nil, shared.ErrMalformedObservation
	}
	return observationSubjectsFromPublicSCRResults(data.Results)
}

func observationSubjectsFromPublicSCRResults(results []*transaction.ApiSmartContractResult) ([]*shared.PublicObservationSubject, error) {
	if results == nil {
		return nil, shared.ErrMalformedObservation
	}
	subjects := make([]*shared.PublicObservationSubject, len(results))
	for i, result := range results {
		subject, err := shared.ObservationSubjectFromPublicSCR(result)
		if err != nil || subject == nil || subject.TransactionHash == nil {
			return nil, shared.ErrMalformedObservation
		}
		subjects[i] = subject
	}
	return subjects, nil
}

// ordinaryBlockCoordinateFields retains field presence when a caller reads the
// existing ordinary full-block payload.
type ordinaryBlockCoordinateFields struct {
	Hash  *string `json:"hash"`
	Nonce *uint64 `json:"nonce"`
	Round *uint64 `json:"round"`
	Shard *uint32 `json:"shard"`
}

// ObservationCoordinatesFromPublicBlockQuery decodes coordinates explicitly
// present in an existing ordinary full-block response, preserving zero and
// full-width numeric fields. The returned fragment is not an observation's
// provenance until its caller independently establishes that relationship.
// No block status, timestamp, transaction or miniblock is promoted into
// canonical finality, freshness or any other observed fact.
func ObservationCoordinatesFromPublicBlockQuery(wire []byte) (*shared.PublicObservationProvenance, error) {
	data, err := decodePublicObservationResponse[ordinaryBlockQueryResponse[ordinaryBlockCoordinateFields]](wire)
	if err != nil || data.Block == nil || data.Block.Hash == nil ||
		data.Block.Nonce == nil || data.Block.Round == nil || data.Block.Shard == nil {
		return nil, shared.ErrMalformedObservation
	}
	return shared.ObservationProvenanceFromSuppliedAsOfBlock(&api.Block{
		Hash: *data.Block.Hash, Nonce: *data.Block.Nonce, Round: *data.Block.Round, Shard: *data.Block.Shard,
	})
}
