package processing

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
)

// sameNativeRecord reports whether incoming is the native record already
// retained under the same unit and hash. A header and an execution result are
// bound to their exact bytes. A header proof is not: consensus accepts any
// signer set above the threshold, the native proofs pool keeps the first valid
// proof it receives for a header, and nodes (or one node before and after a
// shard shuffle) can therefore hold different bitmaps and aggregated
// signatures for one header. Two such proofs certify the same header
// coordinates and are one native record; the caller keeps its retained copy.
// Proof validity stays with the consuming finality owner. Without the native
// marshaller only exact bytes match.
func sameNativeRecord(marshaller marshal.Marshalizer, unit dataRetriever.UnitType, retained, incoming []byte) bool {
	if bytes.Equal(retained, incoming) {
		return true
	}
	if unit != dataRetriever.ProofsUnit || check.IfNil(marshaller) {
		return false
	}
	a, b := &block.HeaderProof{}, &block.HeaderProof{}
	if marshaller.Unmarshal(a, retained) != nil || marshaller.Unmarshal(b, incoming) != nil {
		return false
	}
	return len(a.HeaderHash) != 0 && bytes.Equal(a.HeaderHash, b.HeaderHash) &&
		a.HeaderEpoch == b.HeaderEpoch && a.HeaderNonce == b.HeaderNonce && a.HeaderShardId == b.HeaderShardId &&
		a.HeaderRound == b.HeaderRound && a.IsStartOfEpoch == b.IsStartOfEpoch &&
		len(a.PubKeysBitmap) != 0 && len(a.AggregatedSignature) != 0 &&
		len(b.PubKeysBitmap) != 0 && len(b.AggregatedSignature) != 0
}
