package headerCheck

import (
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/vm"
)

// RequireDRWASigningSet checks native trust parity for an already admitted
// shard and signing epoch. The caller MUST check content (including shard,
// epoch window and non-epoch-start status) before invoking this method. It
// neither verifies a signature nor replaces the full VerifyHeaderProof call.
// This is deliberately separate from the native verifier and its error API.
func (hsv *HeaderSigVerifier) RequireDRWASigningSet(epoch, shard uint32) error {
	keys, err := hsv.nodesCoordinator.GetAllEligibleValidatorsPublicKeysForShard(epoch, shard)
	if errors.Is(err, nodesCoordinator.ErrEpochNodesConfigDoesNotExist) {
		return fmt.Errorf("%w: %w", vm.ErrDRWAValidatorSetUnavailable, err)
	}
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return vm.ErrDRWAValidatorSetUnavailable
	}
	return nil
}
