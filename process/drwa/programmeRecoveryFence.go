package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-go/state"
)

// ProgrammeRecoveryClosureFence is the P11 consumer contract for admitting a
// NEW closure effect. It is an additional negative gate only: an inactive
// fence never authorizes a mutation, overrides terminal seal, or changes the
// rules for truthful completion/refund of existing effects.
type ProgrammeRecoveryClosureFence interface {
	VerifyRecoveryClosureFence(token []byte, epoch uint64, hash []byte) error
}

// ProgrammeRecoveryTerminalAttestation is the exact current P11 observation
// consumed by the terminal owner, not a retirement or supply authorization.
type ProgrammeRecoveryTerminalAttestation interface {
	ReadRecoveryTerminalAttestation(token []byte, epoch uint64, hash []byte) ([]byte, error)
}

// VerifyRecoveryClosureFence reads the same canonical local recovery head as
// the owning writer and the holder fence on the shard. Missing or lagging
// heads fail closed. It installs no head or proof.
func (g *LocalDependencyGate) VerifyRecoveryClosureFence(token []byte, epoch uint64, hash []byte) error {
	if g == nil || g.codec == nil || g.codec.state == nil || g.current == nil || epoch == 0 {
		return errProgrammeRecovery
	}
	return verifyInactiveRecoveryAt(g.codec, g.current, []state.AccountsAdapter{g.codec.state.accounts},
		bytes.Clone(token), epoch, bytes.Clone(hash))
}

// ReadRecoveryTerminalAttestation requires the actual ATTESTED head, exact
// current CEB and WIND_DOWN_SEALED on this shard. The terminal owner must
// still prove its independent seal/position/accounting and finality rules.
func (g *LocalDependencyGate) ReadRecoveryTerminalAttestation(token []byte, epoch uint64, hash []byte) ([]byte, error) {
	if g == nil || g.codec == nil || g.codec.state == nil || g.current == nil || epoch == 0 {
		return nil, errProgrammeRecovery
	}
	return readRecoveryTerminalAttestationAt(g.codec, g.current, []state.AccountsAdapter{g.codec.state.accounts},
		bytes.Clone(token), epoch, bytes.Clone(hash))
}

var _ ProgrammeRecoveryClosureFence = (*LocalDependencyGate)(nil)
var _ ProgrammeRecoveryTerminalAttestation = (*LocalDependencyGate)(nil)
