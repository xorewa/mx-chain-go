package drwa

import (
	"bytes"
)

// RequalificationSetupGeneration is detached canonical lineage data for
// the generation-aware setup producer. A cancelled continuation returns to
// the same CEB epoch but NOT the previous generation. This observation
// attests neither readiness, PA approval nor permission to perform a setup
// effect; the setup producer must establish those independently.
type RequalificationSetupGeneration struct {
	Token, CEBHash, Action, Digest, Receipt []byte
	CEBEpoch, Generation                    uint64
	Outcome                                 string
}

type RequalificationSetupGenerationReader interface {
	ReadRequalificationSetupGeneration(token []byte, epoch uint64, hash []byte) (RequalificationSetupGeneration, error)
	IsInterfaceNil() bool
}

// Read only the exact locally current, completed ordinary P07 continuation.
// The old epoch-only readiness and seal producers must remain closed for a
// new generation until their own generation-aware binding is installed.
func (r *requalificationRecords) ReadRequalificationSetupGeneration(token []byte, epoch uint64, hash []byte) (RequalificationSetupGeneration, error) {
	var result RequalificationSetupGeneration
	err := verifyRegistrationState(r.current.boundary.stores, func() error {
		h, _, err := r.read(token)
		if err != nil || h.phase != "RESUMED" || (h.sourceLRC != "SETUP" && h.sourceLRC != "SETUP_SEALED") {
			return keepNodeLocalFault(err, errRequalification)
		}
		currentEpoch, currentHash := h.current()
		if epoch != currentEpoch || !bytes.Equal(hash, currentHash) {
			return errRequalification
		}
		if _, err = r.current.current.resolve(token, epoch, hash); err != nil {
			return err
		}
		// Retain the canonical action and receipt that re-established the
		// continuation. Only the current setup owner may consume this datum.
		result = RequalificationSetupGeneration{Token: bytes.Clone(h.token), CEBHash: bytes.Clone(currentHash),
			Action: bytes.Clone(h.action), Digest: bytes.Clone(h.digest), Receipt: bytes.Clone(h.receipt),
			CEBEpoch: currentEpoch, Generation: h.generation, Outcome: h.outcome}
		return nil
	})
	if err != nil {
		return RequalificationSetupGeneration{}, err
	}
	return result, nil
}

var _ RequalificationSetupGenerationReader = (*requalificationRecords)(nil)
