package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// AppliedLeg is the metachain's own knowledge of one shard's applied-leg item
// of one of a registered token's readiness effects: it returns the key that
// item has in the shard's system account, and refuses a value that is not
// the envelope of exactly this effect, this shard's leg and this token. The
// key and the leg identity are derived here, from the effect identifier the
// metachain's readiness record holds; nothing the presenter says is used.
// (Part A L2358: the token-admin state a shard acknowledges is bound to the
// registration; AR-26, L2372: the normalisation of burn-for-all is shown by a
// positively present item, never by a missing one.)
func (r *BurnForAllReadiness) AppliedLeg(tokenID, effectID []byte, shard uint32, value []byte) ([]byte, error) {
	if r == nil || len(effectID) != r.codec.hasher.Size() || shard >= r.args.Shards || len(value) == 0 {
		return nil, ErrBurnForAllNotReady
	}
	carrier, err := r.args.Effects.carrier()
	if err != nil {
		return nil, errors.Join(ErrBurnForAllNotReady, err)
	}
	legID, err := carrier.digest("LEG", effectID, binary.BigEndian.AppendUint32(nil, shard))
	if err != nil {
		return nil, errors.Join(ErrBurnForAllNotReady, err)
	}
	key, err := carrier.appliedKey(effectID, legID)
	if err != nil {
		return nil, errors.Join(ErrBurnForAllNotReady, err)
	}
	e, err := carrier.decode(value)
	if err != nil || !bytes.Equal(e.effectID, effectID) || !bytes.Equal(e.legID, legID) || e.targetShard != shard ||
		!bytes.Equal(e.tokenID, tokenID) {
		return nil, ErrBurnForAllNotReady
	}
	return key, nil
}
