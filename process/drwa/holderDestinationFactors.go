package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// destinationHolderFactSource belongs to the holder's canonical decision
// owner. It must read current profile and current final decision heads on the
// execution shard, never a copy from a source-shard carrier. No source is
// installed until the holder writer/reader and admitted formats exist.
type destinationHolderFactSource interface {
	CurrentDestinationHolderFactors(token, holder []byte, epoch uint64) (marked bool, controlEpoch uint64,
		eligibility *holderEligibilityFact, financialCrime *holderFinancialCrimeFact, err error)
	IsInterfaceNil() bool
}

// checkOwnedDestinationHolderFactors is the destination-time C1/C3/C4/D1
// factor composition for a gated direct first native application. The caller
// must supply the exact native credit recipient, current CEB/dependency
// commitments from the carrier owner and its original native operation.
// This is not full transfer, route, replay, exclusion or settlement authority.
func checkOwnedDestinationHolderFactors(operation *rollbackOperation, reader *currentLifecycleReader,
	header *HeaderTimeContext, token []byte, epoch uint64, hash, dependencies, recipient []byte,
	facts destinationHolderFactSource) error {
	if reader == nil || reader.current == nil || check.IfNil(facts) ||
		len(recipient) != len(core.SystemAccountAddress) || reader.coordinator.SelfId() >= reader.coordinator.NumberOfShards() ||
		reader.coordinator.ComputeId(recipient) != reader.coordinator.SelfId() {
		return errForwardEligibilityFactor
	}
	token, recipient = bytes.Clone(token), bytes.Clone(recipient)
	return operation.withWrite(reader.boundary, reader.current.codec.state.accounts, func() error {
		_, err := reader.withBoundCurrentAndApply(header, token, epoch, hash, dependencies, func(view lifecycleReadView) (*vmcommon.VMOutput, error) {
			if view.activation != "Active" || view.lifecycle != "OPEN" {
				return nil, errForwardEligibilityFactor
			}
			at, e := header.Milliseconds()
			if e != nil {
				return nil, e
			}
			e = verifyReadOnlyNativeState(reader.boundary.stores, func() error {
				marked, control, eligibility, crime, err := facts.CurrentDestinationHolderFactors(bytes.Clone(token), bytes.Clone(recipient), view.cebEpoch)
				if err != nil {
					return err
				}
				if !marked {
					return errForwardEligibilityFactor
				}
				expected := holderFactorIdentity{token: token, holder: recipient, cebEpoch: view.cebEpoch, holderControlEpoch: control}
				if err = checkGatedDirectDestinationEligibility(expected, uint64(at), eligibility); err != nil {
					return err
				}
				return checkGatedDirectFinancialCrime(expected, uint64(at), crime)
			}, errForwardEligibilityFactor)
			if e != nil {
				return nil, e
			}
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
		}, nil)
		return err
	})
}
