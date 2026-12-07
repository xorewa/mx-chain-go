package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
)

// observePriorNativePlaneHead reads the exact Owner201 runtime location
// from this importer's own authenticated native execution-parent root.
// An absent result is only native local nonmembership DATA. It is NOT
// INITIAL: accepted genesis, local applicability, exclusive non-deleting/no-
// reset owner history and complete-state/retention qualification are separate
// and remain mandatory. A nonempty item is not a qualified RUNTIME either.
func (f *FinalityImport) observePriorNativePlaneHead(header *HeaderTimeContext) (holderPriorObservation, error) {
	if f == nil {
		return holderPriorObservation{}, ErrFinalityImport
	}
	reader := f.holderPrior
	if f.args.SelfShardID == core.MetachainShardId {
		reader = f.metaControlPrior
	}
	if reader == nil || reader.shard != f.args.SelfShardID {
		return holderPriorObservation{}, ErrFinalityImport
	}
	var value []byte
	out, err := reader.withPriorSystemTrie(header, func(tracker state.DataTrieTracker) error {
		held, _, e := tracker.RetrieveValue([]byte(networkPlaneHeadKey))
		if e != nil {
			return e
		}
		if len(held) > reader.codec.maxBytes {
			return ErrFinalityImport
		}
		value = bytes.Clone(held)
		return nil
	})
	if err != nil {
		return holderPriorObservation{}, err
	}
	if len(value) != 0 {
		out.encoded = value
		out.commitment = reader.codec.hasher.Compute(string(value))
	}
	return out, nil
}
