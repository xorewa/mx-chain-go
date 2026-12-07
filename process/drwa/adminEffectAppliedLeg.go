package drwa

import (
	"encoding/binary"
	"errors"
)

// AppliedLeg returns the applied-leg item of this shard's leg of one protected
// admin effect: the key in this shard's system account and the exact envelope
// the destination wrote under it in the journal step of the baseline mutation
// (Part A L3267-3275). The leg is this shard's own: its index is the shard's
// number. A leg this shard has not applied is an error, never an empty item.
//
// It is the one place that derives the item's key outside the leg's own
// execution: a shard's readiness acknowledgement commits to these items as
// the token-admin state, and must not rebuild the key by reading this file.
// The effect identifiers of a registered token's type and burn-normalisation
// effects are the metachain's (BurnForAllReadiness.Effects).
func (f *AdminEffectFunction) AppliedLeg(effectID []byte) (key, value []byte, err error) {
	carrier, key, err := f.appliedLegKey(effectID)
	if err != nil {
		return nil, nil, err
	}
	value, err = carrier.readApplied(key)
	if err != nil {
		return nil, nil, errors.Join(ErrInvalidAdminEffect, err)
	}
	if len(value) == 0 {
		return nil, nil, ErrInvalidAdminEffect
	}
	return key, value, nil
}

// appliedLegKey is the shared destination owner derivation; no caller chooses a storage key.
func (f *AdminEffectFunction) appliedLegKey(effectID []byte) (*adminCarrier, []byte, error) {
	if f == nil || len(effectID) != f.codec.hasher.Size() {
		return nil, nil, ErrInvalidAdminEffect
	}
	domain := f.args.Domain()
	if len(domain) == 0 || len(domain) > f.codec.maxBytes {
		return nil, nil, ErrInvalidAdminEffect
	}
	carrier := &adminCarrier{codec: f.codec, domain: domain}
	legID, err := carrier.digest("LEG", effectID, binary.BigEndian.AppendUint32(nil, f.args.Shard))
	if err != nil {
		return nil, nil, errors.Join(ErrInvalidAdminEffect, err)
	}
	key, err := carrier.appliedKey(effectID, legID)
	if err != nil {
		return nil, nil, errors.Join(ErrInvalidAdminEffect, err)
	}
	return carrier, key, nil
}
