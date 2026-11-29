package shared

import (
	"strconv"

	"github.com/multiversx/mx-chain-core-go/data/api"
)

// ObservationProvenanceFromSuppliedAsOfBlock copies the explicit public
// coordinates of a full ordinary block DTO. The caller must independently
// establish that this is the as-of block for its observation; this adapter
// neither establishes that relationship nor asserts finality or freshness.
// Unlike BlockInfo, the full Block wire shape includes nonce, round and shard
// even when zero. Its hash is required to identify the supplied block.
func ObservationProvenanceFromSuppliedAsOfBlock(block *api.Block) (*PublicObservationProvenance, error) {
	if block == nil {
		return nil, nil
	}
	hash := ObservationHash(block.Hash)
	if !validObservationHash(hash) {
		return nil, ErrMalformedObservation
	}
	nonce := ObservationUInt64(strconv.FormatUint(block.Nonce, 10))
	round := ObservationUInt64(strconv.FormatUint(block.Round, 10))
	shard := block.Shard
	return &PublicObservationProvenance{
		AsOfBlockHash:  &hash,
		AsOfBlockNonce: &nonce,
		AsOfBlockRound: &round,
		AsOfShard:      &shard,
	}, nil
}
