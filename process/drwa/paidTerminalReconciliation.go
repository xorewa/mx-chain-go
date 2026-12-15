package drwa

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// stagePaidTerminalReconciliation is the native call site for a selected
// paid terminal position subject. It first reads every paid original and its
// canonical terminal result/return from X40's continuation source, then uses
// the existing D4 writer and pending/final host. D4's independent authority
// is a separate mandatory input; a paid outcome cannot authorize comparison.
// No native route registers this call before those owners and C7-18 exist.
func stagePaidTerminalReconciliation(op *rollbackOperation, roots *rootLeafRecords, clock HeaderTimeSource,
	ctx *HeaderTimeContext, paid *paidTerminalValueHistory, independent terminalReconciliationWriterSource,
	host pendingFinalHost, observation reconciliationObservation, origin, certificate []byte) (*vmcommon.VMOutput, error) {
	if op == nil || op.owner == nil || roots == nil || roots.codec == nil || paid == nil ||
		paid.codec != roots.codec || check.IfNil(paid.coordinator) || check.IfNil(paid.source) ||
		paid.coordinator.SelfId() != observation.subject.locus || check.IfNil(independent) || check.IfNil(host) {
		return nil, errReconciliationReadback
	}
	err := verifyReadOnlyNativeState(op.owner.stores, func() error {
		inventory, e := paid.ReadPaidTerminalHistory(observation.subject)
		if e != nil || inventory == nil || len(inventory.Effects) == 0 ||
			!validSetupOriginInventory(inventory, observation.subject.token, observation.subject.epoch,
				observation.subject.cebHash, paid.coordinator.NumberOfShards()) {
			return errPaidTerminalValueHistory
		}
		return nil
	}, errPaidTerminalValueHistory)
	if err != nil {
		return nil, err
	}
	return stageOwnedTerminalReconciliation(op, roots, clock, ctx, independent, host,
		observation, origin, certificate)
}
