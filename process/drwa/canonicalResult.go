package drwa

import (
	"bytes"
	"errors"
	"fmt"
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
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/vm"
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
	if len(raw) == 0 {
		return nil, ErrInvalidAccountWitness
	}
	if err := r.accounts.args.Marshaller.Unmarshal(h, raw); err != nil {
		return nil, errors.Join(ErrInvalidAccountWitness, vm.DRWAKeepClass(err, err))
	}
	if h.GetShardID() != shard {
		return nil, ErrInvalidAccountWitness
	}
	if err := r.integrity.Verify(h); err != nil {
		return nil, err
	}
	return h, nil
}

func (r *canonicalResultReader) decodeProof(raw []byte, header data.HeaderHandler, hash []byte) (*block.HeaderProof, error) {
	// Owner decision 242: epoch-start metachain evidence is an ordinary
	// DRWA refusal, consistently with the R1 route. Native proof rules stay unchanged.
	if header.GetShardID() == core.MetachainShardId && header.IsStartOfEpochBlock() {
		return nil, ErrInvalidAccountWitness
	}
	p := &block.HeaderProof{}
	if len(raw) == 0 {
		return nil, ErrInvalidAccountWitness
	}
	if err := r.accounts.args.Marshaller.Unmarshal(p, raw); err != nil {
		return nil, errors.Join(ErrInvalidAccountWitness, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(p.HeaderHash, hash) || p.HeaderShardId != header.GetShardID() ||
		p.HeaderNonce != header.GetNonce() || p.HeaderRound != header.GetRound() ||
		p.HeaderEpoch != header.GetEpoch() || p.IsStartOfEpoch != header.IsStartOfEpochBlock() ||
		common.IsHeaderExcluded(r.exclusions, header.GetRound(), header.GetShardID(), hash) {
		return nil, ErrInvalidAccountWitness
	}
	return p, nil
}

func (r *canonicalResultReader) proof(raw []byte, header data.HeaderHandler, hash []byte) (*block.HeaderProof, error) {
	p, err := r.decodeProof(raw, header, hash)
	if err != nil {
		return nil, err
	}
	if err = r.proofs.VerifyHeaderProof(p); err != nil {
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

// canonicalProjectionInputs exists only inside the reader's verified paths.
// Keep the original single construction site of canonicalResultProjection.
type canonicalProjectionInputs struct {
	hash    []byte
	h, b, s data.HeaderHandler
	m       *block.MetaBlockV3
	metas   [][]byte
}

type canonicalMetaLinkReader interface {
	IsInterfaceNil() bool
	contains(bNonce, nonce uint64, hash []byte) (bool, error)
	capacity() uint64
}

type canonicalR1Inputs struct {
	limit             int
	window            canonicalMetaLinkReader
	shards            uint32
	sizes             common.FieldsSizeChecker
	requireActivation bool
}

// readBoundedContext is the sole creation site of the authenticated
// projection. Both readers must prove the complete context before it exists.
func (r *canonicalResultReader) readBoundedContext(committedB []byte, consumer, producer uint32, origin []byte,
	w canonicalResultWitness, link ...canonicalR1Inputs,
) (*canonicalResultProjection, error) {
	var inputs *canonicalProjectionInputs
	var err error
	if len(link) == 1 {
		l := link[0]
		inputs, err = r.readR1Context(committedB, consumer, producer, origin, w, l.limit, l.window, l.shards, l.sizes, l.requireActivation)
	} else if len(link) == 0 {
		inputs, err = r.readLegacyContext(committedB, consumer, producer, origin, w)
	} else {
		return nil, ErrInvalidAccountWitness
	}
	if err != nil {
		return nil, err
	}
	return &canonicalResultProjection{
		carryingHash: inputs.hash, carryingHeader: inputs.h, consumerHeader: inputs.b,
		executedHeader: inputs.s, meta: inputs.m, metaHeaderHashes: inputs.metas,
	}, nil
}

// readLegacyContext retains the original proof and direct-anchor path.
func (r *canonicalResultReader) readLegacyContext(committedB []byte, consumer, producer uint32, origin []byte,
	w canonicalResultWitness,
) (*canonicalProjectionInputs, error) {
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
			return &canonicalProjectionInputs{hash: hashH, h: h, b: b, s: s, m: m, metas: authenticatedMetas}, nil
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

type r1MetaProof struct {
	header *block.MetaBlockV3
	hash   []byte
	proof  *block.HeaderProof
}

func r1ValidProofEpoch(b, header data.HeaderHandler) bool {
	return !header.IsStartOfEpochBlock() && header.GetEpoch() <= b.GetEpoch() &&
		b.GetEpoch()-header.GetEpoch() <= 1
}

// readR1Context is the metachain-only R1 reader. Its history window is the
// protected nonce window derived from the certificate validity input. This
// is not a second evaluated clock: existing business certificate time checks
// remain in their typed, operation-owned header-time source.
// Framing, identity and epoch
// checks precede any validator lookup. It keeps the original full native
// proof verification, construction and matched-M reconciliation predicates.
// Installation requires the complete K1-K3 and live-client qualification.
func (r *canonicalResultReader) readR1Context(committedB []byte, consumer, producer uint32, origin []byte,
	w canonicalResultWitness, byteLimit int, window canonicalMetaLinkReader, shards uint32, sizes common.FieldsSizeChecker,
	requireActivation bool,
) (*canonicalProjectionInputs, error) {
	if consumer != core.MetachainShardId || (producer != core.MetachainShardId && producer >= shards) ||
		check.IfNil(window) || check.IfNil(sizes) || len(committedB) == 0 || len(w.MetaHeaders) < 3 {
		return nil, ErrInvalidAccountWitness
	}
	if _, err := canonicalWitnessRemaining(w, byteLimit); err != nil {
		return nil, err
	}
	hash := r.accounts.args.Hasher.Compute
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
		!bytes.Equal(hash(string(w.Account.ExecutedHeader)), origin) ||
		!r1ValidProofEpoch(b, h) {
		return nil, ErrInvalidAccountWitness
	}
	// The held D01 enrollment promotion must retain historical activation
	// and source-epoch checks when it selects R1 rather than the legacy route.
	if requireActivation {
		if r.activation == nil || !r1ValidProofEpoch(b, s) {
			return nil, ErrInvalidAccountWitness
		}
		for _, header := range []data.HeaderHandler{s, b} {
			if err = r.activation(header.GetEpoch(), header.GetRound()); err != nil {
				return nil, err
			}
		}
	}
	hashH := bytes.Clone(hash(string(w.Account.Header)))
	var shardProof *block.HeaderProof
	if producer != core.MetachainShardId {
		shardProof, err = r.decodeProof(w.HeaderProof, h, hashH)
		if err != nil {
			return nil, err
		}
		if !sizes.IsProofSizeValid(shardProof) {
			return nil, ErrInvalidAccountWitness
		}
	} else if len(w.HeaderProof) != 0 {
		return nil, ErrInvalidAccountWitness
	}
	metas := make([]r1MetaProof, len(w.MetaHeaders))
	for i, raw := range w.MetaHeaders {
		parsed, parseErr := r.header(raw, core.MetachainShardId)
		if parseErr != nil {
			return nil, parseErr
		}
		if !r1ValidProofEpoch(b, parsed) ||
			parsed.GetNonce() >= b.GetNonce() || b.GetNonce()-parsed.GetNonce() > window.capacity() {
			return nil, ErrInvalidAccountWitness
		}
		if requireActivation {
			if parseErr = r.activation(parsed.GetEpoch(), parsed.GetRound()); parseErr != nil {
				return nil, parseErr
			}
		}
		digest := bytes.Clone(hash(string(raw)))
		p, parseErr := r.decodeProof(w.MetaProofs[i], parsed, digest)
		if parseErr != nil {
			return nil, parseErr
		}
		if !sizes.IsProofSizeValid(p) {
			return nil, ErrInvalidAccountWitness
		}
		metas[i] = r1MetaProof{header: parsed.(*block.MetaBlockV3), hash: digest, proof: p}
	}
	slices.SortFunc(metas, func(a, b r1MetaProof) int {
		if a.header.Nonce < b.header.Nonce {
			return -1
		}
		if a.header.Nonce > b.header.Nonce {
			return 1
		}
		return 0
	})
	for i, m := range metas {
		if i > 0 {
			prev := metas[i-1]
			if m.header.Nonce <= prev.header.Nonce || m.header.Nonce-prev.header.Nonce != 1 ||
				!bytes.Equal(m.header.GetPrevHash(), prev.hash) {
				return nil, ErrInvalidAccountWitness
			}
		}
		present, lookupErr := window.contains(b.GetNonce(), m.header.Nonce, m.hash)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if !present {
			return nil, ErrInvalidAccountWitness
		}
	}
	if producer == core.MetachainShardId {
		present, lookupErr := window.contains(b.GetNonce(), s.GetNonce(), origin)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if !present {
			return nil, ErrInvalidAccountWitness
		}
	}
	var matched int = -1
	for i, m := range metas {
		matches := producer == core.MetachainShardId && bytes.Equal(m.hash, hashH)
		if producer != core.MetachainShardId {
			matches = r.projection(m.header, h, s, hashH, origin)
		}
		if matches {
			if matched != -1 {
				return nil, ErrInvalidAccountWitness
			}
			matched = i
		}
	}
	if matched == -1 || len(metas)-matched < 3 {
		return nil, ErrInvalidAccountWitness
	}
	// Native proof verification remains mandatory on every supplied proof.
	if shardProof != nil {
		if err = r.verifyR1Proof(shardProof); err != nil {
			return nil, err
		}
	}
	pool, err := headersCache.NewHeadersPoolWithRoundExclusions(config.HeadersPoolConfig{
		MaxHeadersPerShard: len(metas), NumElementsToRemoveOnEviction: 1}, r.exclusions)
	if err != nil {
		return nil, err
	}
	proofs := proofscache.NewProofsPoolWithRoundExclusions(0, len(metas), r.exclusions)
	for i, m := range metas {
		if err = r.verifyR1Proof(m.proof); err != nil {
			return nil, err
		}
		if i > 0 {
			if err = r.validator.IsHeaderConstructionValid(m.header, metas[i-1].header); err != nil {
				return nil, err
			}
		}
		pool.AddHeader(bytes.Clone(m.hash), m.header)
		if !proofs.AddProof(m.proof) {
			return nil, ErrInvalidAccountWitness
		}
	}
	tip := metas[len(metas)-1]
	if b.GetNonce()-tip.header.Nonce == 1 {
		if err = r.validator.IsHeaderConstructionValid(b, tip.header); err != nil {
			return nil, err
		}
	}
	m := metas[matched]
	if !track.HasMetaReconciliationEvidence(pool, proofs, m.header.Nonce, m.hash) {
		return nil, ErrInvalidAccountWitness
	}
	var authenticatedMetas [][]byte
	for i := len(metas) - 1; i >= matched; i-- {
		authenticatedMetas = append(authenticatedMetas, bytes.Clone(metas[i].hash))
	}
	return &canonicalProjectionInputs{hash: hashH, h: h, b: b, s: s, m: m.header, metas: authenticatedMetas}, nil
}

func (r *canonicalResultReader) verifyR1Proof(p *block.HeaderProof) error {
	ready, ok := r.proofs.(interface{ RequireDRWASigningSet(uint32, uint32) error })
	if !ok {
		return ErrInvalidAccountWitness
	}
	if err := ready.RequireDRWASigningSet(p.HeaderEpoch, p.HeaderShardId); err != nil {
		return err
	}
	err := r.proofs.VerifyHeaderProof(p)
	if errors.Is(err, nodesCoordinator.ErrEpochNodesConfigDoesNotExist) {
		return fmt.Errorf("%w: %w", vm.ErrDRWAValidatorSetUnavailable, err)
	}
	return err
}

// readR1 is the reusable canonical proof read. Protected owners opt in to
// activation through readR1Item's caller-owned constraints.
func (r *canonicalResultReader) readR1(committedB []byte, consumer, producer uint32, origin, itemKey []byte,
	w canonicalResultWitness, byteLimit int, window canonicalMetaLinkReader, shards uint32, sizes common.FieldsSizeChecker) ([]byte, error) {
	return r.readR1Item(committedB, consumer, producer, origin, itemKey, w,
		canonicalR1Inputs{limit: byteLimit, window: window, shards: shards, sizes: sizes})
}

// readR1Item shares the account proof read with the held enrollment route.
// The installed caller, never the witness, selects the R1 constraints.
func (r *canonicalResultReader) readR1Item(committedB []byte, consumer, producer uint32, origin, itemKey []byte,
	w canonicalResultWitness, link canonicalR1Inputs) ([]byte, error) {
	p, err := r.readBoundedContext(committedB, consumer, producer, origin, w, link)
	if err != nil {
		return nil, err
	}
	return r.accounts.readFrom(r.accounts.fromAuthenticated(producer, p.carryingHeader, p.executedHeader, origin),
		core.SystemAccountAddress, itemKey, w.Account, link.limit)
}
