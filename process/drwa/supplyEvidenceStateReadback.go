package drwa

import (
	"bytes"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
)

// verifiedOriginSupplyState is a readback of the exact SupplyState committed
// by the canonical SP2-78 closure item. It is not a live remote state view or
// a pre-seal barrier. The owning retirement operation still has to establish
// freshness and exclude intervening writes before any seal may commit.
type verifiedOriginSupplyState struct {
	binding                      SupplyEvidenceBinding
	hash, nonceRoot, origin      []byte
	cumulativeIssued, liveSupply *big.Int
	family                       core.ESDTType
	nextSupplyNonce              uint64
}

// readVerifiedOriginSupplyState binds the actual record bytes to the same
// authenticated result as the cap check. Only the native decoder determines
// the quantities: a separate claimant's live amount, even zero, is never
// sufficient. Roots contains the admitted record and amount bounds.
func (v *SupplyEvidenceVerifier) readVerifiedOriginSupplyState(roots *rootLeafRecords, b SupplyEvidenceBinding,
	origin []byte, family core.ESDTType, evidence, raw []byte) (verifiedOriginSupplyState, error) {
	var none verifiedOriginSupplyState
	if roots == nil || roots.codec == nil || len(raw) == 0 || len(raw) > roots.codec.maxBytes {
		return none, errSupplyEvidence
	}
	verified, err := v.ReadVerifiedSupplyEvidence(b, evidence)
	if err != nil {
		return none, err
	}
	if !bytes.Equal(v.args.Records.hasher.Compute(string(raw)), verified.SupplyStateHash) {
		return none, errSupplyEvidence
	}
	s, err := roots.decodeSupplyRecord(raw)
	if err != nil || !bytes.Equal(s.token, b.Token) || s.originShard != b.OriginShard ||
		!bytes.Equal(s.origin, origin) || s.family != family || s.accounting.cumulativeIssued.Cmp(verified.CumulativeIssued) != 0 {
		return none, errSupplyEvidence
	}
	return verifiedOriginSupplyState{binding: cloneSupplyEvidenceBinding(b), hash: verified.SupplyStateHash, nonceRoot: s.nonceRoot, origin: bytes.Clone(s.origin),
		cumulativeIssued: s.accounting.cumulativeIssued, liveSupply: s.accounting.liveSupply,
		family: s.family, nextSupplyNonce: s.accounting.nextSupplyNonce}, nil
}
