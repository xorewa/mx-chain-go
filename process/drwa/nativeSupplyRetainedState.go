package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-go/state"
)

// nativeRetainedSetupState is a detached observation of the actual selected
// execution parent's protocol-owned state. It establishes neither operation
// authority nor completeness of the token's terminal effect history.
type nativeRetainedSetupState struct {
	prior             holderPriorObservation
	supply, positions []byte
}

// readNativeRetainedSetupState reuses the original selected-parent owner's
// authenticated native trie reads. The caller supplies neither the root nor a
// portable proof. Both exact record locators are read at the same parent;
// absence is distinguished from a read error by the native state owner.
func readNativeRetainedSetupState(header *HeaderTimeContext, setup *SetupShard, prior *holderPriorReader,
	view lifecycleReadView, binding HolderAppliedPlaneBinding) (nativeRetainedSetupState, error) {
	var none nativeRetainedSetupState
	if header == nil || setup == nil || setup.codec == nil || setup.records == nil || prior == nil ||
		prior.codec == nil || prior.codec.state == nil || prior.codec.state.accounts != setup.args.Accounts ||
		prior.shard != setup.args.Coordinator.SelfId() || binding.Shard != prior.shard ||
		!bytes.Equal(view.token, binding.Token) || view.cebEpoch != binding.CEBEpoch ||
		!bytes.Equal(view.cebHash, binding.CEBHash) || view.activation != binding.ActivationState ||
		!bytes.Equal(view.closurePlan, []byte("preserve-and-close")) &&
			!bytes.Equal(view.closurePlan, []byte("burn-and-retire")) {
		return none, errSupplyAccounting
	}
	sk, err := setup.records.outerKey(supplyStatePrefix, view.token)
	if err != nil {
		return none, err
	}
	pk, err := setup.records.outerKey(positionTrackingPrefix, view.token)
	if err != nil {
		return none, err
	}
	var supply, positions []byte
	observed, err := prior.withPriorSystemTrieMode(header, true, func(tracker state.DataTrieTracker) error {
		raw, _, e := tracker.RetrieveValue(sk)
		if e != nil {
			return e
		}
		if len(raw) > setup.codec.maxBytes {
			return errSupplyAccounting
		}
		supply = bytes.Clone(raw)
		raw, _, e = tracker.RetrieveValue(pk)
		if e != nil {
			return e
		}
		if len(raw) > setup.codec.maxBytes {
			return errSupplyAccounting
		}
		positions = bytes.Clone(raw)
		return attestedLocalState(setup.records, view, prior.shard, supply, positions)
	})
	if err != nil {
		return none, err
	}
	if !bytes.Equal(observed.predecessor, binding.Predecessor) ||
		!bytes.Equal(observed.root, binding.PredecessorRoot) {
		return none, errSupplyAccounting
	}
	if err = prior.recheckNativePrior(header, observed); err != nil {
		return none, err
	}
	return nativeRetainedSetupState{prior: observed, supply: supply, positions: positions}, nil
}

// verifyNativeFirstSupplyPredecessor is only the first genesis, origin-only
// SETUP issuance contract. Unlike continuing effects and seal observations,
// it requires the actual retained predecessor to be exactly initialized.
// The existing current-journal reader separately checks the real live
// predecessor and the native writer exclusively owns every successor.
func verifyNativeFirstSupplyPredecessor(setup *SetupShard, view lifecycleReadView, state nativeRetainedSetupState) error {
	if setup == nil || view.cebEpoch != registrationGenesisEpoch ||
		view.activation != "Active" || view.lifecycle != "SETUP" ||
		setup.args.Coordinator.SelfId() != view.supplyOriginShard {
		return errSupplyAccounting
	}
	wantSupply, wantPositions, err := setupInitialRecords(setup.records, view, view.supplyOriginShard)
	if err != nil {
		return err
	}
	if !bytes.Equal(state.supply, wantSupply) || !bytes.Equal(state.positions, wantPositions) {
		return errSupplyAccounting
	}
	return nil
}
