package drwa

import "github.com/multiversx/mx-chain-core-go/core/check"

// verifyNativeOpenFenceOwner restricts the classified setup consumer to the
// existing requalification/recovery owners of the same current CEB store.
// Their host must still establish the canonical complete root roster and
// current root effectivity; this construction check supplies no fence fact.
func (s *SetupOperations) verifyNativeOpenFenceOwner(fences SetupOpenFenceVerifier) error {
	verifier, ok := fences.(*SetupCurrentFenceVerifier)
	if !ok || verifier == nil || verifier.rootCheck == nil {
		return ErrSetupOpenFence
	}
	reader, ok := verifier.reader.(*requalificationRecords)
	if !ok || reader == nil || reader.current == nil || reader.gate == nil || reader.gate.current == nil || reader.gate.codec == nil ||
		reader.gate.codec.state == nil || reader.gas == nil || reader.gas.codec == nil || reader.gas.codec.state == nil ||
		check.IfNil(reader.host) || reader.current.current != reader.gate.current || reader.gas.boundary != reader.current.boundary ||
		reader.recovery == nil || check.IfNil(reader.recovery.host) || reader.gas.requalification != reader ||
		reader.recovery.requal != reader || reader.gas.recovery != reader.recovery {
		return ErrSetupOpenFence
	}
	origin := s.args.Origin
	if origin == nil || reader.gate.current != origin.args.Seal.args.Dependencies.current ||
		reader.gate.codec.state.accounts != origin.codec.state.accounts ||
		reader.gas.codec.state.accounts != origin.codec.state.accounts {
		return ErrSetupOpenFence
	}
	return nil
}
