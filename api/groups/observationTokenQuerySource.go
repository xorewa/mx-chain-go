package groups

import (
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-go/api/shared"
)

// ObservationFragmentsFromPublicTokenQuery reads the existing successful
// getESDTBalance/getESDTNFTData response, whose tokenData and blockInfo are
// returned together by a single ordinary token query. It copies only the
// existing public token identity and the response's blockInfo display
// coordinates. Their co-presentation is not evidence that all underlying
// account reads share a state root. The caller establishes the response's
// source; these fragments do not assert holder identity, canonical finality,
// producer admission or any DRWA outcome.
// No route or ordinary response is changed.
func ObservationFragmentsFromPublicTokenQuery(wire []byte) (*shared.PublicObservationSubject, *shared.PublicObservationProvenance, error) {
	data, err := decodePublicObservationResponse[struct {
		// The two ordinary token DTOs share tokenIdentifier and the NFT
		// DTO also permits the optional nonce.
		TokenData *ESDTNFTTokenData `json:"tokenData"`
		BlockInfo *api.BlockInfo    `json:"blockInfo"`
	}](wire)
	if err != nil || data.TokenData == nil || data.BlockInfo == nil {
		return nil, nil, shared.ErrMalformedObservation
	}
	subject, err := data.TokenData.ObservationSubject()
	if err != nil || subject == nil {
		return nil, nil, shared.ErrMalformedObservation
	}
	provenance, err := shared.ObservationProvenanceFromPublicBlockInfo(data.BlockInfo)
	if err != nil {
		return nil, nil, err
	}
	return subject, provenance, nil
}
