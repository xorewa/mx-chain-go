package drwa

import (
	"bytes"
	"encoding/binary"
)

// nativeValueHistoryTag separates the value origin's completeness proof from
// the administrative and emergency origins' proofs. EXPERIMENTAL form.
const nativeValueHistoryTag = "DRWA/VALUE_HISTORY/PRE_OPEN/v1"

// nativePreOpenValueHistory is the native value origin of the pre-OPEN
// inventory (Q8b; SP2-45/46). A value OpenEffect is added only by the
// execution-shard source accounting, inside the original journal and under a
// local OPEN lifecycle (withNativeValueOpen); OpenEffects.Add refuses
// SETUP_SEALED, and the metachain originates none. Before the first OPEN the
// complete value history is therefore what the canonical records this
// metachain holds establish: its own accumulator of the token, created at
// registration, its lifecycle record, the current CEB, and every execution
// shard's presenter-credited readiness (whose journal creates that shard's
// accumulator) and quiescence (the
// shard's commitment, behind its own seal fence, to that accumulator being
// explicitly empty). Every one of them is read; an absent, unknown, stale or
// incomplete record refuses and is never read as zero. The reader supplies no
// list, accepts no caller observation and writes nothing.
type nativePreOpenValueHistory struct {
	origin     *SetupOrigin
	effects    *OpenEffects
	operations *SetupOperations
}

// IsInterfaceNil returns true if there is no value under the interface.
func (v *nativePreOpenValueHistory) IsInterfaceNil() bool { return v == nil }

// ReadPreOpenEffectInventory returns the explicit (empty) value history of
// the first OPEN, bound to the token, epoch, current CEB, the complete target
// universe and the credited readiness and quiescence application commitments.
func (v *nativePreOpenValueHistory) ReadPreOpenEffectInventory(token []byte, epoch uint64, hash []byte) (*SetupOriginEffectInventory, error) {
	if v == nil || v.origin == nil || v.effects == nil || v.effects.codec == nil || epoch != registrationGenesisEpoch {
		return nil, errSetupControlCompletion
	}
	// The local source remains readable while the three-origin OPEN inventory
	// is held uninstalled. If that inventory is installed, it must name this
	// same reader; verifyPreOpenInventory separately requires all three owners.
	if v.operations != nil && (v.operations.args.Origin != v.origin ||
		v.operations.effects != nil && v.operations.effects != v.effects ||
		v.operations.args.NativeAdminHistory == nil || v.operations.args.NativeAdminHistory.open != v.effects ||
		v.operations.preOpenOwners != nil && v.operations.preOpenOwners.Value != v) {
		return nil, errSetupControlCompletion
	}
	o := v.origin
	account, _, set, err := v.effects.load(token)
	if err != nil || set.count != 0 {
		return nil, keepNodeLocalFault(err, errSetupControlCompletion)
	}
	actualEpoch, phase, _, err := lifecycleSealRead(o.codec, account, token)
	if err != nil || actualEpoch != epoch || phase != "SETUP_SEALED" && phase != "OPEN" {
		return nil, keepNodeLocalFault(err, errSetupControlCompletion)
	}
	// Each phase instance is derived through the native dependency gate,
	// which authenticates the current CEB pointer, its retained body and
	// that body's hash against hash before any phase record is read.
	proofs := make([][]byte, 0, 2)
	for i, phase := range []string{setupReadinessPhase, setupQuiescencePhase} {
		t, e := o.transitionToCome(token, epoch, hash, phase)
		if e != nil {
			return nil, keepNodeLocalFault(e, errSetupControlCompletion)
		}
		proof, e := o.setupApplicationProof(t, i == 0)
		if e != nil {
			return nil, keepNodeLocalFault(e, errSetupControlCompletion)
		}
		proofs = append(proofs, proof)
	}
	shards := o.args.Seal.args.Shards
	binding, err := o.codec.frame([]byte(nativeValueHistoryTag), token, binary.BigEndian.AppendUint64(nil, epoch), hash,
		binary.BigEndian.AppendUint32(nil, shards), binary.BigEndian.AppendUint64(nil, set.count), proofs[0], proofs[1])
	if err != nil {
		return nil, err
	}
	return &SetupOriginEffectInventory{Token: bytes.Clone(token), Epoch: epoch, CEBHash: bytes.Clone(hash),
		CompleteProof: o.codec.hasher.Compute(string(binding)), Effects: []SetupOriginTerminalEffect{}}, nil
}

// BindNativeSetupValueHistory installs the native value origin on the
// classified metachain setup owner, after its native administrative origin
// and its original emergency class binding, over the very accumulator that
// administrative origin maintains. If the original emergency class is not
// installed, the value origin is held and the complete inventory stays
// uninstalled: OPEN remains refused. It reads and writes no state.
func (s *SetupOperations) BindNativeSetupValueHistory(effects *OpenEffects) error {
	// NewSetupOperations already bound this administrative origin, and its
	// accumulator, to the setup owner's own store, funding and host.
	if s == nil || !s.nativeOpenOwnersRequired || s.nativeValueHistory != nil ||
		s.args.NativeAdminHistory == nil || effects != s.args.NativeAdminHistory.open {
		return ErrSetupTransition
	}
	value := &nativePreOpenValueHistory{origin: s.args.Origin, effects: effects, operations: s}
	if s.nativeEmergencyHistory != nil {
		if err := s.BindNativePreOpenValueInventory(value); err != nil {
			return err
		}
	}
	s.nativeValueHistory = value
	return nil
}

var _ SetupPreOpenEffectInventoryReader = (*nativePreOpenValueHistory)(nil)
