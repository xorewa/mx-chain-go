package drwa

import (
	"bytes"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever/dataPool/headersCache"
	proofscache "github.com/multiversx/mx-chain-go/dataRetriever/dataPool/proofsCache"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/track"
)

// readMetaToShard is the held inverse result reader for a selected shard
// execution B (Part A 5260–5271; O168, O174). R1 evaluation belongs to the
// earlier metachain execution: a shard cannot own an R1 slot. This proves the
// exact native metachain Q/result/K/root/item through B's references. It does
// not establish that an arbitrary Q carries an authorized R1-checked
// statement, nor any destination-local current effectivity, replica or ACK.
// Those class and local-owner predicates must be established separately.
func (r *canonicalResultReader) readMetaToShard(committedB []byte, consumer, shards uint32, origin, itemKey []byte,
	w canonicalResultWitness, byteLimit int, sizes common.FieldsSizeChecker) ([]byte, error) {
	if consumer == core.MetachainShardId || consumer >= shards || check.IfNil(sizes) ||
		r.activation == nil || len(w.HeaderProof) != 0 || len(w.MetaHeaders) < 3 {
		return nil, ErrInvalidAccountWitness
	}
	if _, err := canonicalWitnessRemaining(w, byteLimit); err != nil {
		return nil, err
	}
	b, err := r.header(w.Consumer, consumer)
	if err != nil {
		return nil, err
	}
	s, err := r.header(w.Account.ExecutedHeader, core.MetachainShardId)
	if err != nil {
		return nil, err
	}
	h, err := r.header(w.Account.Header, core.MetachainShardId)
	if err != nil {
		return nil, err
	}
	hash := r.accounts.args.Hasher.Compute
	if !bytes.Equal(hash(string(w.Consumer)), committedB) || !bytes.Equal(hash(string(w.Account.ExecutedHeader)), origin) ||
		!r1ValidProofEpoch(b, s) || !r1ValidProofEpoch(b, h) {
		return nil, ErrInvalidAccountWitness
	}
	for _, header := range []data.HeaderHandler{b, s} {
		if err = r.activation(header.GetEpoch(), header.GetRound()); err != nil {
			return nil, err
		}
	}
	refs := b.(data.ShardHeaderHandler).GetMetaBlockHashes()
	if len(refs) == 0 || len(refs) > process.MaxMetaHeadersAllowedInOneShardBlock {
		return nil, ErrInvalidAccountWitness
	}

	// Bound and authenticate every supplied proof's coordinates and the
	// complete witness-only ancestry before consulting the signing sets.
	// Extra branches and disconnected records cannot be survivor evidence.
	metas := make([]r1MetaProof, len(w.MetaHeaders))
	for i, raw := range w.MetaHeaders {
		header, parseErr := r.header(raw, core.MetachainShardId)
		if parseErr != nil {
			return nil, parseErr
		}
		if !r1ValidProofEpoch(b, header) {
			return nil, ErrInvalidAccountWitness
		}
		if parseErr = r.activation(header.GetEpoch(), header.GetRound()); parseErr != nil {
			return nil, parseErr
		}
		digest := hash(string(raw))
		proof, parseErr := r.decodeProof(w.MetaProofs[i], header, digest)
		if parseErr != nil {
			return nil, parseErr
		}
		if !sizes.IsProofSizeValid(proof) {
			return nil, ErrInvalidAccountWitness
		}
		metas[i] = r1MetaProof{header: header.(*block.MetaBlockV3), hash: digest, proof: proof}
	}
	slices.SortFunc(metas, func(a, b r1MetaProof) int {
		switch {
		case a.header.Nonce < b.header.Nonce:
			return -1
		case a.header.Nonce > b.header.Nonce:
			return 1
		default:
			return 0
		}
	})
	matched := metas[0]
	if !bytes.Equal(matched.hash, hash(string(w.Account.Header))) ||
		!bytes.Equal(metas[len(metas)-1].hash, refs[len(refs)-1]) {
		return nil, ErrInvalidAccountWitness
	}
	// The native importer binds every overlapping reference, not only
	// the last anchor (FinalityImport.importShard).
	for i := 0; i < len(refs) && i < len(metas); i++ {
		if !bytes.Equal(refs[len(refs)-1-i], metas[len(metas)-1-i].hash) {
			return nil, ErrInvalidAccountWitness
		}
	}
	for i := 1; i < len(metas); i++ {
		previous, next := metas[i-1], metas[i]
		if next.header.Nonce <= previous.header.Nonce || next.header.Nonce-previous.header.Nonce != 1 ||
			!bytes.Equal(next.header.GetPrevHash(), previous.hash) {
			return nil, ErrInvalidAccountWitness
		}
		if err = r.validator.IsHeaderConstructionValid(next.header, previous.header); err != nil {
			return nil, err
		}
	}
	pool, err := headersCache.NewHeadersPoolWithRoundExclusions(config.HeadersPoolConfig{
		MaxHeadersPerShard: len(metas), NumElementsToRemoveOnEviction: 1}, r.exclusions)
	if err != nil {
		return nil, err
	}
	proofs := proofscache.NewProofsPoolWithRoundExclusions(0, len(metas), r.exclusions)
	for _, m := range metas {
		if err = r.verifyR1Proof(m.proof); err != nil {
			return nil, err
		}
		pool.AddHeader(bytes.Clone(m.hash), m.header)
		if !proofs.AddProof(m.proof) {
			return nil, ErrInvalidAccountWitness
		}
	}
	if !track.HasMetaReconciliationEvidence(pool, proofs, matched.header.Nonce, matched.hash) {
		return nil, ErrInvalidAccountWitness
	}
	// H and matched are the very same native bytes. Read the result from
	// that authenticated object, not a re-decoded or purported root.
	return r.accounts.readFrom(r.accounts.fromAuthenticated(core.MetachainShardId, matched.header, s, origin),
		core.SystemAccountAddress, itemKey, w.Account, byteLimit)
}
