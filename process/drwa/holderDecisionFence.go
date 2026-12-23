package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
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
		err = g.VerifyRecoveryClosureFence(token, epoch, hash)
	}
	if vm.ClassOfDRWAError(err) != vm.DRWADeterministic {
		return vm.DRWAMarkNodeLocal(err)
	}
	if errors.Is(err, errProgrammeRecovery) || errors.Is(err, errRequalification) ||
		errors.Is(err, errCurrentLocalDependency) || errors.Is(err, errInvalidRegistrationRecord) ||
		errors.Is(err, state.ErrAccNotFound) {
		return ErrHolderDecisionAdmission
	}
	return err
}

var _ HolderDecisionFence = (*LocalDependencyGate)(nil)

// VerifyCurrentizedTarget is the production shard's read-only F07
// requalification participant. It consumes the existing native owning
// requalification record and complete current dependency view. Missing,
// merely READY, cancelled, stale or mismatched records do not currentize
// the target. No requalification write or authority is inferred.
func (g *LocalDependencyGate) VerifyCurrentizedTarget(token []byte, epoch uint64, hash []byte) error {
	if g == nil || g.codec == nil || g.codec.state == nil || g.current == nil || epoch == 0 {
		return errRequalification
	}
	return verifyCurrentizedTargetAt(g, []state.AccountsAdapter{g.codec.state.accounts}, bytes.Clone(token), epoch, bytes.Clone(hash))
}

var _ HolderDecisionRequalification = (*LocalDependencyGate)(nil)
