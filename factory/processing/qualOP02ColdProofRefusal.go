//go:build drwa_op02_qualification

package processing

import (
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/process"
)

// OP02 never executes a transaction or imports a canonical result. Its
// product constructor still requires the canonical-result verifier, so the
// offline reader installs an object that refuses every proof operation.
type op02ColdProofRefusal struct{}

func (*op02ColdProofRefusal) VerifyRandSeedAndLeaderSignature(data.HeaderHandler) error {
	return errOP02ColdCopy
}
func (*op02ColdProofRefusal) VerifyRandSeed(data.HeaderHandler) error        { return errOP02ColdCopy }
func (*op02ColdProofRefusal) VerifyLeaderSignature(data.HeaderHandler) error { return errOP02ColdCopy }
func (*op02ColdProofRefusal) VerifySignature(data.HeaderHandler) error       { return errOP02ColdCopy }
func (*op02ColdProofRefusal) VerifySignatureForHash(data.HeaderHandler, []byte, []byte, []byte) error {
	return errOP02ColdCopy
}
func (*op02ColdProofRefusal) VerifyHeaderProof(data.HeaderProofHandler) error { return errOP02ColdCopy }
func (p *op02ColdProofRefusal) IsInterfaceNil() bool                          { return p == nil }

var _ process.InterceptedHeaderSigVerifier = (*op02ColdProofRefusal)(nil)
