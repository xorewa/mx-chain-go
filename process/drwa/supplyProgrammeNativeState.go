package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// readNativeSupplyProgrammeState obtains the exact canonical local origin
// supply record in the existing current lifecycle/header and original
// rollback owner. SupplyState records supply accounting, not the programme's
// direction/factor matrix, scope, action provenance, or redemption policy.
// The programme policy reader must bind those independently; this method
// cannot turn accounting presence into permission to issue or burn.
func (r *setupLocalStateReader) readNativeSupplyProgrammeState(header *HeaderTimeContext, requested lifecycleReadView) ([]byte, error) {
	if r == nil || r.current == nil || r.current.current == nil || r.records == nil || header == nil ||
		r.current.coordinator.SelfId() != requested.supplyOriginShard {
		return nil, errSupplyAccounting
	}
	var raw []byte
	_, err := r.withInitializedState(header, requested.token, requested.cebEpoch, requested.cebHash,
		func(view lifecycleReadView, local localSetupState) (*vmcommon.VMOutput, error) {
			if view.activation != requested.activation || view.lifecycle != requested.lifecycle ||
				view.tokenType != requested.tokenType || !bytes.Equal(view.supplyOrigin, requested.supplyOrigin) ||
				view.supplyOriginShard != requested.supplyOriginShard || !bytes.Equal(view.closurePlan, requested.closurePlan) ||
				local.supply == nil || local.supply.accounting == nil {
				return nil, errSupplyAccounting
			}
			raw = bytes.Clone(local.supplyRaw)
			return nil, nil
		})
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// supplyProgrammePolicyOwner verifies the independently current programme
// material and exact authenticated action against the observed native origin
// record. No policy can be reconstructed from accounting counters alone.
type supplyProgrammePolicyOwner interface {
	VerifySupplyProgramme(*HeaderTimeContext, lifecycleReadView, []byte, []byte) (supplyProgrammeObservation, error)
	IsInterfaceNil() bool
}

// heldSupplyProgrammePolicyOwner provides the current fail-closed O2/O3
// disposition. It never derives programme policy from native accounting or
// manufactures a current authority observation. An admitted, independently
// authenticated policy producer must replace this disposition explicitly.
type heldSupplyProgrammePolicyOwner struct{}

var _ supplyProgrammePolicyOwner = heldSupplyProgrammePolicyOwner{}

func (heldSupplyProgrammePolicyOwner) IsInterfaceNil() bool { return false }

func (heldSupplyProgrammePolicyOwner) VerifySupplyProgramme(*HeaderTimeContext, lifecycleReadView, []byte, []byte) (supplyProgrammeObservation, error) {
	return supplyProgrammeObservation{}, errSupplyAccounting
}

type nativeSupplyProgrammeReader struct {
	reader *setupLocalStateReader
	policy supplyProgrammePolicyOwner
}

var _ supplyProgrammeReader = (*nativeSupplyProgrammeReader)(nil)

func (r *nativeSupplyProgrammeReader) IsInterfaceNil() bool { return r == nil }

func (r *nativeSupplyProgrammeReader) ReadSupplyProgramme(header *HeaderTimeContext, view lifecycleReadView, digest []byte) (supplyProgrammeObservation, error) {
	if r == nil || r.reader == nil || r.reader.current == nil || r.reader.current.current == nil || r.reader.current.current.codec == nil ||
		len(digest) != r.reader.current.current.codec.hasher.Size() {
		return supplyProgrammeObservation{}, errSupplyAccounting
	}
	if check.IfNil(r.policy) {
		// Do not read accounting as evidence of a programme policy while the
		// independently current producer is absent.
		return (heldSupplyProgrammePolicyOwner{}).VerifySupplyProgramme(header, view, digest, nil)
	}
	var obs supplyProgrammeObservation
	raw, err := r.reader.readNativeSupplyProgrammeState(header, view)
	if err != nil {
		return obs, err
	}
	err = verifyRegistrationState(r.reader.current.boundary.stores, func() error {
		var e error
		obs, e = r.policy.VerifySupplyProgramme(header, cloneLifecycleReadView(view), bytes.Clone(digest), raw)
		return e
	})
	if err != nil {
		return supplyProgrammeObservation{}, err
	}
	if !bytes.Equal(obs.digest, digest) {
		return supplyProgrammeObservation{}, errSupplyAccounting
	}
	return obs, nil
}
