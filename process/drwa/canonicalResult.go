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

// canonicalResultWitness is a DRWA prototype input, not an allocated wire form.
// MetaHeaders/MetaProofs are paired native protobuf bytes. Their arrival order
// is immaterial: the reader follows only the ancestry selected by B. The account
// proof authenticates the origin's COMPLETE bounded finalization commitment list.
type canonicalResultWitness struct {
	Consumer                []byte
	Account                 AccountItemWitness
	HeaderProof             []byte
	MetaHeaders, MetaProofs [][]byte
}

// canonicalResultReader composes existing native proof, ancestry, positive
// reconciliation and account-trie checks. It has no node-local finality view.
// The owner must independently admit B and the native header/result/projection
// context through the pinned processors, and bind epoch/configuration, exclusion
// history and a dedicated proof cache before calling it. Hashes supplied by a
// requester cannot select that context. No runtime owner is installed here.
//
// Prototype choice authorized by the owner: require the EXISTING positive native
// reconciliation witness even on the normally one-child path. This delays that
// normal path; it neither invents a depth nor closes AR-01 DESIGN_OPEN.
type canonicalResultReader struct {
	accounts   *ResultAccountReader
	validator  process.HeaderConstructionValidator
	proofs     process.InterceptedHeaderSigVerifier
	integrity  process.HeaderIntegrityVerifier
	exclusions common.RoundExclusionHandler
	// Activation is the admitted deployment's historical native epoch/round
	// predicate. It is installed by the native owner, never by a witness.
	activation func(uint32, uint64) error
}

func newCanonicalResultReader(accounts *ResultAccountReader, validator process.HeaderConstructionValidator,
	proofs process.InterceptedHeaderSigVerifier, integrity process.HeaderIntegrityVerifier,
	exclusions common.RoundExclusionHandler) (*canonicalResultReader, error) {
	if accounts == nil || check.IfNil(validator) || check.IfNil(proofs) || check.IfNil(integrity) || check.IfNil(exclusions) {
		return nil, ErrInvalidAccountWitness
	}
	return &canonicalResultReader{accounts: accounts, validator: validator, proofs: proofs, integrity: integrity, exclusions: exclusions}, nil
}

func (r *canonicalResultReader) header(raw []byte, shard uint32) (data.HeaderHandler, error) {
	var h data.HeaderHandler = &block.HeaderV3{}
	if shard == core.MetachainShardId {
		h = &block.MetaBlockV3{}
	}
	if len(raw) == 0 || r.accounts.args.Marshaller.Unmarshal(h, raw) != nil || h.GetShardID() != shard {
		return nil, ErrInvalidAccountWitness
	}
	if err := r.integrity.Verify(h); err != nil {
		return nil, err
	}
	return h, nil
}

func (r *canonicalResultReader) proof(raw []byte, header data.HeaderHandler, hash []byte) (*block.HeaderProof, error) {
	p := &block.HeaderProof{}
	if len(raw) == 0 || r.accounts.args.Marshaller.Unmarshal(p, raw) != nil ||
		!bytes.Equal(p.HeaderHash, hash) || p.HeaderShardId != header.GetShardID() ||
		p.HeaderNonce != header.GetNonce() || p.HeaderRound != header.GetRound() ||
		p.HeaderEpoch != header.GetEpoch() || p.IsStartOfEpoch != header.IsStartOfEpochBlock() ||
		common.IsHeaderExcluded(r.exclusions, header.GetRound(), header.GetShardID(), hash) {
		return nil, ErrInvalidAccountWitness
	}
	if err := r.proofs.VerifyHeaderProof(p); err != nil {
		return nil, err
	}
	return p, nil
}

// read authenticates one origin's bounded item list. committedB and both shard
// IDs are native-owner inputs. The prototype origin reuses S's native hash;
// no new allocator, hash formula, release codec or G3 family mapping is selected.
// Inputs and native dependencies must remain stable throughout the call.
func (r *canonicalResultReader) read(committedB []byte, consumer, producer uint32, origin, itemKey []byte,
	w canonicalResultWitness, byteLimit int) ([]byte, error) {
	projection, err := r.readContext(committedB, consumer, producer, origin, w, byteLimit)
	if err != nil {
		return nil, err
	}
	// The root of the headers the context read decoded and authenticated,
	// bound to the origin it authenticated (DEFECTS item 48).
	return r.accounts.readFrom(r.accounts.fromAuthenticated(producer, projection.carryingHeader, projection.executedHeader, origin),
		core.SystemAccountAddress, itemKey, w.Account, byteLimit)
}

// readAbsent authenticates a missing native account/item at the same S/H/M/B
// boundary. It grants no class no-work, execution, history or funding permission;
// read's native-owner admission and source-era configuration gates still apply.
func (r *canonicalResultReader) readAbsent(committedB []byte, consumer, producer uint32, origin, itemKey []byte,
	w canonicalResultWitness, byteLimit int) error {
	projection, err := r.readContext(committedB, consumer, producer, origin, w, byteLimit)
	if err != nil {
		return err
	}
	return r.accounts.readAbsentFrom(r.accounts.fromAuthenticated(producer, projection.carryingHeader, projection.executedHeader, origin),
		core.SystemAccountAddress, itemKey, w.Account, byteLimit)
}

// readContext retains the existing native proof/ancestry/projection checks for
// both account outcomes; the witness cannot select a different admission path.
func (r *canonicalResultReader) readContext(committedB []byte, consumer, producer uint32, origin []byte,
	w canonicalResultWitness, byteLimit int,
) (*canonicalResultProjection, error) {
	if _, err := canonicalWitnessRemaining(w, byteLimit); err != nil {
		return nil, err
	}
	return r.readBoundedContext(committedB, consumer, producer, origin, w)
}

func canonicalWitnessRemaining(w canonicalResultWitness, byteLimit int) (int, error) {
	if len(w.MetaHeaders) == 0 || len(w.MetaHeaders) != len(w.MetaProofs) || len(w.MetaHeaders) > byteLimit/2 {
		return 0, ErrInvalidAccountWitness
	}
	remaining := byteLimit
	charge := func(raw []byte) bool {
		if len(raw) > remaining {
			return false
		}
		remaining -= len(raw)
		return true
	}
	for _, raw := range [][]byte{w.Consumer, w.Account.Header, w.Account.ExecutedHeader, w.HeaderProof} {
		if !charge(raw) {
			return 0, ErrInvalidAccountWitness
		}
	}
	for _, list := range [][][]byte{w.MetaHeaders, w.MetaProofs, w.Account.AccountProof, w.Account.DataProof} {
		for _, raw := range list {
			if len(raw) == 0 || !charge(raw) {
				return 0, ErrInvalidAccountWitness
			}
		}
	}
	return remaining, nil
}

func cloneCanonicalResultWitness(w canonicalResultWitness) canonicalResultWitness {
	copyList := func(raw [][]byte) [][]byte {
		out := slices.Clone(raw)
		for i, item := range out {
			out[i] = bytes.Clone(item)
		}
		return out
	}
	w.Consumer, w.HeaderProof = bytes.Clone(w.Consumer), bytes.Clone(w.HeaderProof)
	w.Account.Header, w.Account.ExecutedHeader = bytes.Clone(w.Account.Header), bytes.Clone(w.Account.ExecutedHeader)
	w.MetaHeaders, w.MetaProofs = copyList(w.MetaHeaders), copyList(w.MetaProofs)
	w.Account.AccountProof, w.Account.DataProof = copyList(w.Account.AccountProof), copyList(w.Account.DataProof)
	return w
}

type canonicalResultProjection struct {
	carryingHash   []byte
	carryingHeader data.HeaderHandler
	consumerHeader data.HeaderHandler
	executedHeader data.HeaderHandler
	meta           *block.MetaBlockV3
	// Ordered from B's anchor back to the matching projection, inclusive.
	metaHeaderHashes [][]byte
}

// readBoundedContext returns the exact visited meta header that verified the
// projection. It never substitutes another entry from the supplied witness.
func (r *canonicalResultReader) readBoundedContext(committedB []byte, consumer, producer uint32, origin []byte,
	w canonicalResultWitness,
) (*canonicalResultProjection, error) {
	hash := r.accounts.args.Hasher.Compute
	if len(committedB) == 0 {
		return nil, ErrInvalidAccountWitness
	}
	// Each header is decoded once and its bytes are bound to their hash
	// AFTER that decode: bytes changed while they were being decoded do not
	// pass as the committed header (DEFECTS items 42 to 44, and the consumer
	// header's own case).
	b, err := r.header(w.Consumer, consumer)
	if err != nil {
		return nil, err
	}
	s, err := r.header(w.Account.ExecutedHeader, producer)
	if err != nil {
		return nil, err
	}
	h, err := r.header(w.Account.Header, producer)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(hash(string(w.Consumer)), committedB) ||
		!bytes.Equal(hash(string(w.Account.ExecutedHeader)), origin) {
		return nil, ErrInvalidAccountWitness
	}
	// The source and consuming executions must belong to the admitted
	// activation history. S's identity is checked above and its complete
	// native result is authenticated by H below; the witness cannot choose
	// a different activation schedule or manufacture an eligible origin.
	if r.activation != nil {
		if err = r.activation(s.GetEpoch(), s.GetRound()); err != nil {
			return nil, err
		}
		if err = r.activation(b.GetEpoch(), b.GetRound()); err != nil {
			return nil, err
		}
	}
	hashH := bytes.Clone(hash(string(w.Account.Header)))
	if producer != core.MetachainShardId {
		if _, err = r.proof(w.HeaderProof, h, hashH); err != nil {
			return nil, err
		}
	} else if len(w.HeaderProof) != 0 {
		return nil, ErrInvalidAccountWitness
	}
	anchor := b.GetPrevHash()
	if consumer != core.MetachainShardId {
		refs := b.(data.ShardHeaderHandler).GetMetaBlockHashes()
		if len(refs) == 0 || len(refs) > process.MaxMetaHeadersAllowedInOneShardBlock {
			return nil, ErrInvalidAccountWitness
		}
		anchor = refs[len(refs)-1]
	}
	// This index contains only bounded supplied bytes, never pool-selected state.
	indices := make(map[string]int, len(w.MetaHeaders))
	for i, raw := range w.MetaHeaders {
		key := string(hash(string(raw)))
		if _, duplicate := indices[key]; duplicate {
			return nil, ErrInvalidAccountWitness
		}
		indices[key] = i
	}
	pool, err := headersCache.NewHeadersPoolWithRoundExclusions(config.HeadersPoolConfig{
		MaxHeadersPerShard: len(w.MetaHeaders), NumElementsToRemoveOnEviction: 1}, r.exclusions)
	if err != nil {
		return nil, err
	}
	proofs := proofscache.NewProofsPoolWithRoundExclusions(0, len(w.MetaHeaders), r.exclusions)
	var newer data.HeaderHandler
	var authenticatedMetas [][]byte
	for visited := 0; visited < len(w.MetaHeaders); visited++ {
		i, found := indices[string(anchor)]
		if !found {
			return nil, ErrInvalidAccountWitness
		}
		current, parseErr := r.header(w.MetaHeaders[i], core.MetachainShardId)
		if parseErr != nil {
			return nil, parseErr
		}
		proof, proofErr := r.proof(w.MetaProofs[i], current, anchor)
		if proofErr != nil {
			return nil, proofErr
		}
		if newer != nil {
			if err = r.validator.IsHeaderConstructionValid(newer, current); err != nil {
				return nil, err
			}
		} else if consumer == core.MetachainShardId {
			if err = r.validator.IsHeaderConstructionValid(b, current); err != nil {
				return nil, err
			}
		}
		pool.AddHeader(bytes.Clone(anchor), current)
		if !proofs.AddProof(proof) {
			return nil, ErrInvalidAccountWitness
		}
		authenticatedMetas = append(authenticatedMetas, bytes.Clone(anchor))
		m := current.(*block.MetaBlockV3)
		matches := bytes.Equal(anchor, hashH) && producer == core.MetachainShardId
		if producer != core.MetachainShardId {
			matches = r.projection(m, h, s, hashH, origin)
		}
		if matches {
			if !track.HasMetaReconciliationEvidence(pool, proofs, m.Nonce, anchor) {
				return nil, ErrInvalidAccountWitness
			}
			return &canonicalResultProjection{
				carryingHash: hashH, carryingHeader: h, consumerHeader: b, executedHeader: s,
				meta: m, metaHeaderHashes: authenticatedMetas,
			}, nil
		}
		newer = current
		anchor = current.GetPrevHash()
	}
	return nil, ErrInvalidAccountWitness
}

// Native M admission validates the complete ShardInfo projection (shardInfo.go,
// metablockProposal.go). Here bind its proposal to H and its executed identity
// to S; H's COMPLETE native result/root is authenticated by the account reader.
// Projection metadata is never used as a substitute for that result/root proof.
func (r *canonicalResultReader) projection(m *block.MetaBlockV3, h, s data.HeaderHandler, hashH, hashS []byte) bool {
	proposals, executed := 0, 0
	for _, p := range m.ShardInfoProposal {
		if p.ShardID == h.GetShardID() && bytes.Equal(p.HeaderHash, hashH) {
			if p.Nonce != h.GetNonce() || p.Round != h.GetRound() || p.Epoch != h.GetEpoch() {
				return false
			}
			proposals++
		}
	}
	for _, p := range m.ShardInfo {
		if p.ShardID == s.GetShardID() && bytes.Equal(p.HeaderHash, hashS) {
			if p.Nonce != s.GetNonce() || p.Round != s.GetRound() || p.Epoch != s.GetEpoch() {
				return false
			}
			executed++
		}
	}
	return proposals == 1 && executed == 1
}

// promoteCanonicalResult obtains the complete commitment list from S's native
// authenticated system-account root before entering the existing atomic import.
// Proof verification writes only the reader's dedicated proof cache, never the
// execution store. Class-specific Canonical/Observe obligations remain mandatory;
// this is not a permissive replacement host or an installed block dispatcher.
func (r *pendingFinalRecords) promoteCanonicalResult(native *canonicalResultReader, committedB []byte,
	consumer, producer uint32, items []pendingFinalPromotion, witness canonicalResultWitness,
	maxItems, byteLimit int) error {
	if native == nil || maxItems <= 0 || len(items) == 0 || len(items) > maxItems || byteLimit <= 0 {
		return ErrInvalidAccountWitness
	}
	remaining := byteLimit
	frozen := make([]pendingFinalPromotion, 0, len(items))
	for _, item := range items {
		p, err := r.preparePromotion(item.candidate, item.evidence)
		if err != nil {
			return err
		}
		for _, raw := range [][]byte{p.encoded, p.evidence} {
			if len(raw) > remaining {
				return ErrInvalidAccountWitness
			}
			remaining -= len(raw)
		}
		frozen = append(frozen, pendingFinalPromotion{candidate: p.candidate, evidence: p.evidence})
	}
	origin := frozen[0].candidate.origin
	key, err := r.key("origin", origin)
	if err != nil {
		return err
	}
	encoded, err := native.read(committedB, consumer, producer, origin, key, witness, remaining)
	if err != nil {
		return err
	}
	committedItems, err := r.decodeOriginItems(encoded)
	if err != nil {
		return err
	}
	return r.promoteResult(frozen, committedItems, maxItems, byteLimit)
}
