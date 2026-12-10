package config

import (
	"encoding/json"
	"errors"
	"math"

	"github.com/multiversx/mx-chain-core-go/core"
)

// ErrDRWAPositionBoundsUnavailable refuses an incomplete, malformed, or absent
// position resource proposal. Parsing does not admit a value or operation.
var ErrDRWAPositionBoundsUnavailable = errors.New("DRWA P1 position bounds unavailable or invalid")

// DRWAP1PositionBounds is read-only experimental profile data. Neither
// construction nor decoding establishes competent admission or native effectivity.
type DRWAP1PositionBounds struct {
	MaxLegs, MaxKeys int
	LeafVersion      core.TrieNodeVersion
}

// decodeDRWAP1PositionBounds checks the proposed optional representation.
// Actual numeric values and native trie version selection remain owner inputs.
func decodeDRWAP1PositionBounds(raw []byte) (DRWAP1PositionBounds, error) {
	var none DRWAP1PositionBounds
	names := []string{"max_legs", "max_keys", "leaf_version"}
	fields, err := drwaParamsObject(raw, names...)
	if err != nil || len(fields) != len(names) {
		return none, ErrDRWAPositionBoundsUnavailable
	}
	var legs, keys uint64
	var version *core.TrieNodeVersion
	if json.Unmarshal(fields[names[0]], &legs) != nil ||
		json.Unmarshal(fields[names[1]], &keys) != nil ||
		json.Unmarshal(fields[names[2]], &version) != nil || version == nil ||
		legs == 0 || keys == 0 || legs > math.MaxInt || keys > math.MaxInt {
		return none, ErrDRWAPositionBoundsUnavailable
	}
	switch *version {
	case core.NotSpecified, core.AutoBalanceEnabled:
		return DRWAP1PositionBounds{MaxLegs: int(legs), MaxKeys: int(keys), LeafVersion: *version}, nil
	default:
		return none, ErrDRWAPositionBoundsUnavailable
	}
}

// P1PositionBounds returns the detached proposed profile data, if present.
// Only a verified active profile owner may determine its current effectivity.
func (p *DRWAProfileParams) P1PositionBounds() (DRWAP1PositionBounds, error) {
	if p == nil || p.position == nil {
		return DRWAP1PositionBounds{}, ErrDRWAPositionBoundsUnavailable
	}
	return *p.position, nil
}
