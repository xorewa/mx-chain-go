package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
)

// nativeOriginSCRReferences discovers the complete native SCR reference list
// for one known origin/consumer after the existing canonical-origin read.
// It preserves source order and does not trim to B's currently proposed work.
// Empty references are not an authenticated no-work result for the class list.
// Native admission, first eligibility, class applicability and funding remain
// caller obligations; this method neither imports nor applies any item.
func (r *pendingFinalRecords) nativeOriginSCRReferences(native *canonicalResultReader, committedB []byte,
	consumer, producer uint32, origin []byte, w canonicalResultWitness, byteLimit int,
) ([]byte, []data.MiniBlockHeaderHandler, error) {
	if native == nil || consumer == producer || consumer == core.MetachainShardId || producer == core.MetachainShardId ||
		len(origin) == 0 || len(origin) > byteLimit {
		return nil, nil, ErrInvalidAccountWitness
	}
	if _, err := canonicalWitnessRemaining(w, byteLimit); err != nil {
		return nil, nil, err
	}
	// Own the bounded witness and identities before codec and proof callbacks:
	// the header decoded below for the references is the one the read
	// authenticated, never a later state of the caller's slice.
	committedB, origin = bytes.Clone(committedB), bytes.Clone(origin)
	w = cloneCanonicalResultWitness(w)
	key, err := r.key("origin", origin)
	if err != nil {
		return nil, nil, err
	}
	projection, err := native.readBoundedContext(committedB, consumer, producer, origin, w)
	if err != nil {
		return nil, nil, err
	}
	// The root of the headers the context read authenticated, bound to the
	// origin (DEFECTS item 48).
	value, err := native.accounts.readFrom(native.accounts.fromAuthenticated(producer, projection.carryingHeader, projection.executedHeader, origin),
		core.SystemAccountAddress, key, w.Account, byteLimit)
	if err != nil {
		return nil, nil, err
	}
	// The references are those of the header the read decoded and
	// authenticated; its bytes are not decoded a second time (DEFECTS 42).
	h, ok := projection.carryingHeader.(*block.HeaderV3)
	if !ok || h == nil {
		return nil, nil, ErrInvalidAccountWitness
	}
	origins := 0
	var references []data.MiniBlockHeaderHandler
	for _, result := range h.ExecutionResults {
		if result == nil || result.BaseExecutionResult == nil ||
			!bytes.Equal(result.BaseExecutionResult.HeaderHash, origin) {
			continue
		}
		origins++
		for _, header := range result.GetMiniBlockHeadersHandlers() {
			mb, ok := header.(*block.MiniBlockHeader)
			if !ok || mb == nil {
				return nil, nil, ErrInvalidAccountWitness
			}
			if mb.Type != block.SmartContractResultBlock || mb.SenderShardID != producer ||
				mb.ReceiverShardID != consumer {
				continue
			}
			if len(mb.Hash) == 0 {
				return nil, nil, ErrInvalidAccountWitness
			}
			references = append(references, mb)
		}
	}
	if origins != 1 {
		return nil, nil, ErrInvalidAccountWitness
	}
	return value, references, nil
}
