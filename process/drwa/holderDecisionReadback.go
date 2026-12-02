package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
)

// ReadLocalFinalHolderHead reads the local pending/final owner's final slot
// for the exact holder key. An absent slot in an existing storage account
// returns empty bytes and commitment. A missing storage account refuses.
// This is not holder admission, profile initialization, a proof of first-ever
// use or a CEB-bound factor. The approved class-specific decoder and current
// profile/authority/plane/fence readers are still necessary for those uses.
//
// Consumers must call this within the native state read/operation boundary;
// it does not construct a separate journal owner or cache remote decisions.
func (a *HolderDecisionAdmission) ReadLocalFinalHolderHead(class HolderDecisionClass, token, holder []byte) ([]byte, []byte, error) {
	if a == nil {
		return nil, nil, ErrHolderDecisionAdmission
	}
	token, holder = bytes.Clone(token), bytes.Clone(holder)
	key, err := HolderDecisionKey(class, token, holder)
	if err != nil {
		return nil, nil, err
	}
	if a.args.Coordinator.ComputeId(holder) != a.args.Coordinator.SelfId() {
		return nil, nil, ErrHolderDecisionAdmission
	}
	raw, commitment, err := a.heads.final(key)
	if errors.Is(err, state.ErrAccNotFound) {
		return nil, nil, ErrHolderDecisionAdmission
	}
	return raw, commitment, err
}

// VerifyLocalHolderEOA establishes only B3 from the actual holder-shard
// account. It does not establish a holder profile or its control epoch and
// therefore is not, by itself, a HolderDecisionAccount implementation.
// Missing or structurally ineligible accounts are ordinary refusals; storage
// faults are propagated rather than converted to positive or negative facts.
func (a *HolderDecisionAdmission) VerifyLocalHolderEOA(holder []byte) error {
	if a == nil || len(holder) != len(core.SystemAccountAddress) ||
		a.args.Coordinator.ComputeId(holder) != a.args.Coordinator.SelfId() {
		return ErrHolderDecisionAdmission
	}
	err := directEOA(a.args.Accounts, bytes.Clone(holder))
	if errors.Is(err, errDirectHolderRoute) || errors.Is(err, state.ErrAccNotFound) {
		return ErrHolderDecisionAdmission
	}
	return err
}
