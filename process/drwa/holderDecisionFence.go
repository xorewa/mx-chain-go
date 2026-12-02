package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-go/state"
)

// VerifyHolderDecisionFence reads the explicit local recovery and ordinary
// requalification heads using their owning record codecs and inactive
// predicate. A gate with no current decoder or a missing head refuses.
// This is a reader only; it creates no recovery owner or genesis head.
func (g *LocalDependencyGate) VerifyHolderDecisionFence(token []byte, epoch uint64) error {
	if g == nil || g.current == nil || epoch == 0 {
		return ErrHolderDecisionAdmission
	}
	token = bytes.Clone(token)
	hash, _, err := g.VerifyCurrentEpoch(token, epoch)
	if err == nil {
		err = verifyInactiveRecoveryAt(g.codec, g.current, []state.AccountsAdapter{g.codec.state.accounts}, token, epoch, hash)
	}
	if errors.Is(err, errProgrammeRecovery) || errors.Is(err, errRequalification) ||
		errors.Is(err, errCurrentLocalDependency) || errors.Is(err, errInvalidRegistrationRecord) ||
		errors.Is(err, state.ErrAccNotFound) {
		return ErrHolderDecisionAdmission
	}
	return err
}

var _ HolderDecisionFence = (*LocalDependencyGate)(nil)
