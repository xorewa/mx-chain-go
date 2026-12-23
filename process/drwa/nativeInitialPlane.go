package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// NativeInitialPlaneBinding is the original import owner's detached local
// observation, not a certificate. Its evaluated block and prior root come
// from the actual native chain, never from a call or an external root.
// The original open deployment identity supplies the pinned metachain
// genesis header/root on both loci. Both consumers must open that exact
// authoritative genesis trie and bind its INITIAL item commitment; the
// shard still needs independent accepted own-shard applicability/history.
type NativeInitialPlaneBinding struct {
	Shard                        uint32
	Executing, Predecessor, Root []byte
	Domain                       []byte
	GenesisHash, GenesisRoot     []byte
	InitialCommitment            []byte
}

// NativeInitialPlaneCanonicalSource is the classified original native
// finality source's independent accepted-genesis and selected local path
// prerequisite. It proves neither exclusive protected-head ownership nor
// local plane applicability, and cannot supply INITIAL by itself.
type NativeInitialPlaneCanonicalSource interface {
	FinalityEvidenceSource
	VerifyNativeInitialCanonicalHistory(NativeInitialPlaneBinding) error
}

// NativeInitialPlaneSelectedStateSource is the same native history owner's
// committed-root traversal prerequisite. The verification callback is bound
// by the private local FinalityImport; the source independently selects
// each exact retained root. Neither it nor the callback establishes the
// separate historic exclusive writer or own-shard applicability proof.
type NativeInitialPlaneSelectedStateSource interface {
	NativeInitialPlaneCanonicalSource
	VerifyNativeInitialSelectedState(NativeInitialPlaneBinding, func(root []byte, genesis bool) error) error
}

// NativeInitialPlaneCheckpointedStateSource is the same committed-root
// traversal for the INITIAL plane's own root check only. The source may keep
// the verified prefix as this node's extending checkpoint (R-2), because the
// check is monotone: a root that passes strictly passes relaxed. A callback
// that must observe every root uses VerifyNativeInitialSelectedState.
type NativeInitialPlaneCheckpointedStateSource interface {
	VerifyNativeInitialPlaneSelectedState(NativeInitialPlaneBinding, func(root []byte, genesis bool) error) error
}

// NativeInitialOwnShardApplicabilitySource is the existing native history
// owner's local joint-enable observation, not a release or plane certificate.
// It binds each selected local committed result to the same actual configured
// activation predicate and the original evaluated header. Independent actual
// executable and metachain authority continuity remain required.
type NativeInitialOwnShardApplicabilitySource interface {
	NativeInitialPlaneSelectedStateSource
	VerifyNativeInitialOwnShardApplicability(*HeaderTimeContext, NativeInitialPlaneBinding, func(root []byte, genesis bool) error) error
}

// NativeInitialPlaneHistorySource is a capability of the EXISTING native
// finality/retention owner, not an input to the operation. Success requires
// the independent Owner201 accepted-genesis and canonical completeness
// proof: exclusive non-deleting/no-reset head ownership, complete state and
// retention through reorg/recovery, and actual own-shard applicability and
// history for this exact evaluated block and local predecessor. Absence of
// a runtime item, a GAS nonce, pool/header presence or an individual leg
// receipt cannot supply this capability. An implementation may refuse
// unsupported lifecycle or shard cases; capability alone is not evidence.
type NativeInitialPlaneHistorySource interface {
	FinalityEvidenceRetentionSource
	VerifyNativeInitialPlaneHistory(NativeInitialPlaneBinding) error
}

// NativeInitialExecutedReleaseSource is the original factory's authenticated
// release-continuity observation. On a shard the FinalityImport joins it to
// the independently selected metachain predecessor and detached full-depth
// state history; this capability alone is never an INITIAL admission.
type NativeInitialExecutedReleaseSource interface {
	FinalityEvidenceSource
	VerifyNativeInitialExecutedRelease(NativeInitialPlaneBinding) error
}

// nativeInitialTrieStorage verifies native content-addressed node reads
// without generating a portable proof, changing storage or accepting a
// caller-supplied witness. INITIAL and current holder lineage share this
// native storage adapter; the actual trie traversal remains upstream.
type nativeInitialTrieStorage struct {
	common.StorageManager
	hasher        hashing.Hasher
	lastReadError error
}

func (v *nativeInitialTrieStorage) Get(key []byte) ([]byte, error) {
	raw, err := v.StorageManager.Get(key)
	return v.authenticate(key, raw, err)
}

func (v *nativeInitialTrieStorage) GetFromCurrentEpoch(key []byte) ([]byte, error) {
	raw, err := v.StorageManager.GetFromCurrentEpoch(key)
	return v.authenticate(key, raw, err)
}

func (v *nativeInitialTrieStorage) authenticate(key, raw []byte, err error) ([]byte, error) {
	if err != nil {
		v.lastReadError = err
		return nil, err
	}
	if len(key) != v.hasher.Size() || len(raw) == 0 || !bytes.Equal(v.hasher.Compute(string(raw)), key) {
		return nil, ErrFinalityImport
	}
	return bytes.Clone(raw), nil
}

func (v *nativeInitialTrieStorage) Put(_, _ []byte) error { return ErrFinalityImport }
func (v *nativeInitialTrieStorage) Remove(_ []byte) error { return ErrFinalityImport }
func (v *nativeInitialTrieStorage) IsInterfaceNil() bool  { return v == nil }

// requireNativeInitialNonmembership is restricted to a detached authenticated
// native data trie. Check both physical coordinates supported by the native
// tracker: the historical root may predate the current auto-balance flags.
// Neither a logical read nor a flag-dependent lookup alone proves absence.
func (r *holderPriorReader) requireNativeInitialNonmembership(tracker state.DataTrieTracker) error {
	key := []byte(networkPlaneHeadKey)
	value, _, err := tracker.RetrieveValue(key)
	if err != nil {
		return err
	}
	if len(value) != 0 {
		return ErrFinalityImport
	}
	dataTrie, ok := tracker.DataTrie().(common.Trie)
	if !ok || check.IfNil(dataTrie) {
		return ErrFinalityImport
	}
	for _, physical := range [][]byte{key, r.codec.hasher.Compute(string(key))} {
		value, _, err = dataTrie.Get(physical)
		if err != nil {
			return err
		}
		if len(value) != 0 {
			return ErrFinalityImport
		}
	}
	return nil
}

// recheckNativePrior compares the block-lifetime capture with the live
// native execution-chain owner. Do not compare the mutable current accounts
// root after BeginBlock: legitimate imported records may already be in its
// original journal. The exact immutable predecessor root is independently
// checked against the selected native execution result instead.
// Every check repeats one made at capture or earlier in the same
// invocation, so a failure is this node's own execution context changing
// (S3, REVIEW_RECHECK R-5): vm.DRWAContextChanged, never a public refusal.
func (r *holderPriorReader) recheckNativePrior(header *HeaderTimeContext, expected holderPriorObservation) error {
	if r == nil || header == nil {
		return vm.DRWAContextChanged(ErrFinalityImport)
	}
	r.mut.RLock()
	defer r.mut.RUnlock()
	identity, shard := header.HeaderIdentity()
	_, epoch, nonce, round, err := header.ExecutionCoordinates()
	if err != nil || nonce == 0 || r.active == nil || shard != r.shard ||
		!bytes.Equal(identity, r.active.executing) ||
		!bytes.Equal(expected.predecessor, r.active.predecessor) ||
		!bytes.Equal(expected.root, r.active.root) {
		return vm.DRWAContextChanged(ErrFinalityImport)
	}
	if err = r.activation(epoch, round); err != nil {
		return vm.DRWAContextChanged(err)
	}
	prior, hash, root := r.chain.GetLastExecutedBlockHeaderAndInfo()
	if check.IfNil(prior) || !prior.IsHeaderV3() || prior.GetShardID() != shard ||
		prior.GetNonce() != nonce-1 || !bytes.Equal(hash, expected.predecessor) ||
		!bytes.Equal(root, expected.root) {
		return vm.DRWAContextChanged(ErrFinalityImport)
	}
	actual, err := core.CalculateHash(r.codec.marshaller, r.codec.hasher, prior)
	if err != nil || !bytes.Equal(actual, expected.predecessor) {
		return vm.DRWAContextChanged(ErrFinalityImport)
	}
	result := r.chain.GetLastExecutionResult()
	if check.IfNil(result) || result.GetHeaderNonce() != prior.GetNonce() ||
		!bytes.Equal(result.GetHeaderHash(), expected.predecessor) || !bytes.Equal(result.GetRootHash(), expected.root) {
		return vm.DRWAContextChanged(ErrFinalityImport)
	}
	after, afterHash, afterRoot := r.chain.GetLastExecutedBlockHeaderAndInfo()
	if check.IfNil(after) || after.GetShardID() != shard || after.GetNonce() != prior.GetNonce() ||
		!bytes.Equal(afterHash, expected.predecessor) || !bytes.Equal(afterRoot, expected.root) {
		return vm.DRWAContextChanged(ErrFinalityImport)
	}
	actual, err = core.CalculateHash(r.codec.marshaller, r.codec.hasher, after)
	if err != nil || !bytes.Equal(actual, expected.predecessor) {
		return vm.DRWAContextChanged(ErrFinalityImport)
	}
	return nil
}

// nativeInitialCandidate retains only locally authenticated INITIAL
// prerequisites. It independently observes the reserved runtime head in the
// same selected prior as the immutable metachain minimum inventory, and
// checks the runtime head was absent in the actual genesis trie as well.
// These observations are never proof of complete history or of an INITIAL
// state being in effect.
func (f *FinalityImport) nativeInitialCandidate(header *HeaderTimeContext) (NativeInitialPlaneBinding, error) {
	var none NativeInitialPlaneBinding
	if f == nil || header == nil {
		return none, ErrFinalityImport
	}
	identity, shard := header.HeaderIdentity()
	if shard != f.args.SelfShardID {
		return none, ErrFinalityImport
	}
	reader := f.holderPrior
	var prior holderPriorObservation
	var err error
	binding := NativeInitialPlaneBinding{Shard: shard, Executing: identity}
	if shard == core.MetachainShardId {
		reader = f.metaControlPrior
		// The authenticated genesis and selected prior traversals check
		// both exact minimum inventory and reserved runtime nonmembership.
		initial, e := f.observePriorMetaInitialDataMode(header, true)
		if e != nil {
			return none, e
		}
		prior = initial.prior
		plane := append([]byte("NORMAL"), make([]byte, 8)...)
		plane = append(plane, initial.minimum.releaseDigest[:]...)
		binding.Domain, binding.GenesisHash, binding.GenesisRoot = initial.domain, initial.genesisHash, initial.genesisRoot
		binding.InitialCommitment = bytes.Clone(reader.codec.hasher.Compute(string(plane)))
	} else {
		// The activation of the evaluated header is configuration
		// (deterministic); the trie read of the selected prior root is this
		// node's storage for a missing node, the committed state otherwise.
		prior, err = reader.withPriorSystemTrieModeRead(header, true, reader.requireNativeInitialNonmembership, vm.DRWAStoreFault)
		if err != nil {
			return none, err
		}
		// Resolve the live original deployment source only for an
		// explicit INITIAL evaluation. The F07 check compares this
		// domain to its own already-pinned current-control binding;
		// bindInitialDeployment independently checks the startup identity.
		if f.args.HolderPriorDomain == nil {
			return none, ErrFinalityImport
		}
		domain := f.args.HolderPriorDomain()
		if len(domain) != reader.codec.hasher.Size() {
			return none, ErrFinalityImport
		}
		binding.Domain = bytes.Clone(domain)
	}
	if err = reader.recheckNativePrior(header, prior); err != nil {
		return none, err
	}
	binding.Predecessor, binding.Root = prior.predecessor, prior.root
	return binding, nil
}

func (b NativeInitialPlaneBinding) equal(other NativeInitialPlaneBinding) bool {
	return b.Shard == other.Shard && bytes.Equal(b.Executing, other.Executing) &&
		bytes.Equal(b.Predecessor, other.Predecessor) && bytes.Equal(b.Root, other.Root) &&
		bytes.Equal(b.Domain, other.Domain) && bytes.Equal(b.GenesisHash, other.GenesisHash) &&
		bytes.Equal(b.GenesisRoot, other.GenesisRoot) && bytes.Equal(b.InitialCommitment, other.InitialCommitment)
}

func (b NativeInitialPlaneBinding) clone() NativeInitialPlaneBinding {
	b.Executing, b.Predecessor, b.Root = bytes.Clone(b.Executing), bytes.Clone(b.Predecessor), bytes.Clone(b.Root)
	b.Domain, b.GenesisHash, b.GenesisRoot = bytes.Clone(b.Domain), bytes.Clone(b.GenesisHash), bytes.Clone(b.GenesisRoot)
	b.InitialCommitment = bytes.Clone(b.InitialCommitment)
	return b
}

// bindInitialDeployment uses the already independently pinned original
// startup identity, including on a shard. This cannot establish complete
// canonical history or that a local shard has applied INITIAL.
func (f *FinalityImport) bindInitialDeployment(candidate NativeInitialPlaneBinding) (NativeInitialPlaneBinding, error) {
	var none NativeInitialPlaneBinding
	if f.args.InitialPlaneDeploymentIdentity == nil {
		return none, ErrFinalityImport
	}
	deployment := f.args.InitialPlaneDeploymentIdentity()
	if deployment == nil {
		// The original factory resolves this node's open identity record
		// (drwaInitialHistoryIdentity: database path, startup history and
		// the open identity unit). Its absence is node-local.
		return none, vm.DRWAConfigFault("INITIAL plane deployment identity", ErrFinalityImport)
	}
	if !bytes.Equal(deployment.Domain(), candidate.Domain) {
		return none, ErrFinalityImport
	}
	raw, hash := deployment.Header(), deployment.GenesisHash()
	if len(hash) != f.args.Hasher.Size() || !bytes.Equal(f.args.Hasher.Compute(string(raw)), hash) {
		return none, ErrFinalityImport
	}
	genesis := &block.MetaBlock{}
	if err := f.args.Marshaller.Unmarshal(genesis, raw); err != nil ||
		genesis.GetShardID() != core.MetachainShardId || genesis.GetEpoch() != deployment.GenesisEpoch() ||
		len(genesis.GetRootHash()) != f.args.Hasher.Size() {
		return none, ErrFinalityImport
	}
	if candidate.Shard == core.MetachainShardId &&
		(!bytes.Equal(candidate.GenesisHash, hash) || !bytes.Equal(candidate.GenesisRoot, genesis.GetRootHash())) {
		return none, ErrFinalityImport
	}
	candidate.GenesisHash, candidate.GenesisRoot = hash, bytes.Clone(genesis.GetRootHash())
	return candidate, nil
}

// bindNativeShardNetworkGenesis reopens the actual metachain genesis
// trie generated into the original native user trie storage. No local
// genesis-plane record, remote value, or caller-selected root substitutes
// for it; an unavailable retained node is a refusal. This authenticates
// authoritative genesis DATA, not per-shard application or full history.
func (f *FinalityImport) bindNativeShardNetworkGenesis(candidate NativeInitialPlaneBinding) (NativeInitialPlaneBinding, error) {
	var none NativeInitialPlaneBinding
	if f == nil || f.holderPrior == nil || f.args.MetaControlInitial == nil ||
		candidate.Shard != f.args.SelfShardID || candidate.Shard == core.MetachainShardId {
		return none, ErrFinalityImport
	}
	r, input := f.holderPrior, f.args.MetaControlInitial
	minimum := initialProgrammeMinimum(input.Minimum)
	if !minimum.valid() || input.DomainSource == nil || len(candidate.InitialCommitment) != 0 ||
		!bytes.Equal(input.DomainSource(), candidate.Domain) {
		return none, ErrFinalityImport
	}
	resolved, err := f.bindInitialDeployment(candidate)
	if err != nil {
		return none, keepNodeLocalFault(err, ErrFinalityImport)
	}
	if !resolved.equal(candidate) {
		return none, ErrFinalityImport
	}
	domain, err := common.ComputeDRWANetworkDomain(input.ChainID, candidate.GenesisHash, r.codec.hasher)
	if err != nil || !bytes.Equal(domain, candidate.Domain) {
		return none, ErrFinalityImport
	}
	err = r.withNativeSystemTrie(candidate.GenesisRoot, true, func(tracker state.DataTrieTracker) error {
		actual, e := readMinimumGenesisItems(tracker.RetrieveValue)
		if e != nil {
			return e
		}
		if actual != minimum {
			return ErrFinalityImport
		}
		return r.requireNativeInitialNonmembership(tracker)
	})
	if err != nil {
		// A pruned or unreadable genesis trie node is this node's storage;
		// a minimum or membership refusal is the committed genesis state.
		return none, vm.DRWAStoreFault(err)
	}
	resolved, err = f.bindInitialDeployment(candidate)
	if err != nil {
		return none, keepNodeLocalFault(err, ErrFinalityImport)
	}
	if !resolved.equal(candidate) || !bytes.Equal(input.DomainSource(), candidate.Domain) {
		return none, ErrFinalityImport
	}
	plane := append([]byte("NORMAL"), make([]byte, 8)...)
	plane = append(plane, minimum.releaseDigest[:]...)
	candidate.InitialCommitment = bytes.Clone(r.codec.hasher.Compute(string(plane)))
	return candidate, nil
}

// verifyNativeShardInitialLocalGenesis checks the actual own-shard
// genesis header/root from the original chain owner, not the authoritative
// metachain root and not a root from the operation. A genuine absent
// system account is itself authenticated nonmembership only at that
// accepted local genesis. This cannot establish subsequent history.
func (f *FinalityImport) verifyNativeShardInitialLocalGenesis(candidate NativeInitialPlaneBinding) error {
	if f == nil || f.holderPrior == nil || check.IfNil(f.args.HolderPriorChain) ||
		candidate.Shard != f.args.SelfShardID || candidate.Shard == core.MetachainShardId {
		return ErrFinalityImport
	}
	r, chain := f.holderPrior, f.args.HolderPriorChain
	genesis := chain.GetGenesisHeader()
	hash := bytes.Clone(chain.GetGenesisHeaderHash())
	size := r.codec.hasher.Size()
	if check.IfNil(genesis) || genesis.GetShardID() != candidate.Shard ||
		len(hash) != size || len(genesis.GetRootHash()) != size {
		return ErrFinalityImport
	}
	root := bytes.Clone(genesis.GetRootHash())
	actual, err := core.CalculateHash(r.codec.marshaller, r.codec.hasher, genesis)
	if err != nil || !bytes.Equal(actual, hash) {
		return ErrFinalityImport
	}
	if err = r.withNativeSystemTrieMode(root, true, true, r.requireNativeInitialNonmembership); err != nil {
		return vm.DRWAStoreFault(err)
	}
	after := chain.GetGenesisHeader()
	if check.IfNil(after) || after.GetShardID() != candidate.Shard ||
		!bytes.Equal(after.GetRootHash(), root) || !bytes.Equal(chain.GetGenesisHeaderHash(), hash) {
		return ErrFinalityImport
	}
	actual, err = core.CalculateHash(r.codec.marshaller, r.codec.hasher, after)
	if err != nil || !bytes.Equal(actual, hash) {
		return ErrFinalityImport
	}
	return nil
}

func (f *FinalityImport) verifyNativeInitialPlane(header *HeaderTimeContext, candidate NativeInitialPlaneBinding) (result error) {
	candidate, err := f.bindInitialDeployment(candidate)
	if err != nil {
		return err
	}
	// Do not start a potentially expensive canonical path read while the
	// independent exclusive-head/applicability owner is not even present.
	// On a qualified path both observations must refer to this exact native
	// selected root, and the full proof cannot bypass the native path owner.
	history, ok := f.args.Source.(NativeInitialPlaneHistorySource)
	if !ok || check.IfNil(history) {
		return ErrFinalityImport
	}
	canonical, ok := f.args.Source.(NativeInitialPlaneCanonicalSource)
	if !ok || check.IfNil(canonical) {
		return ErrFinalityImport
	}
	var shardRelease NativeInitialExecutedReleaseSource
	if candidate.Shard != core.MetachainShardId {
		candidate, err = f.bindNativeShardNetworkGenesis(candidate)
		if err != nil {
			return err
		}
		if err = f.verifyNativeShardInitialLocalGenesis(candidate); err != nil {
			return err
		}
	}
	var scope NativeInitialCompositeProgress
	if scoped, ok := f.args.Source.(NativeInitialCompositeProgress); ok {
		if err = scoped.BeginNativeInitialComposite(candidate); err != nil {
			return err
		}
		scope = scoped
	}
	f.initialShardHistoryMu.Lock()
	f.initialPlaneCompositeActive = true
	f.initialShardHistoryMu.Unlock()
	defer func() {
		incomplete := errors.Is(result, ErrInitialHistoryIncomplete)
		f.initialShardHistoryMu.Lock()
		f.initialPlaneCompositeActive = false
		if !incomplete {
			f.initialShardHistory = nil
		}
		f.initialShardHistoryMu.Unlock()
		if scope != nil {
			scope.EndNativeInitialComposite(incomplete)
		}
	}()
	if candidate.Shard != core.MetachainShardId {
		selected, ok := f.args.Source.(NativeSelectedMetaPredecessorSource)
		release, releaseOK := f.args.Source.(NativeInitialExecutedReleaseSource)
		if !ok || check.IfNil(selected) || !releaseOK || check.IfNil(release) {
			return ErrFinalityImport
		}
		shardRelease = release
		predecessor, selectedErr := selected.NativeSelectedMetaPredecessor(candidate.clone())
		if selectedErr != nil {
			// The replay classes every return at its source (factory
			// drwaSelectedMeta*.go; error class rules r1 R-1, rule W): this
			// node's store, records, wiring and per-node budget are
			// node-local, the progress stop is pending, and a refusal of
			// hash-authenticated committed content is the public refusal.
			if vm.ClassOfDRWAError(selectedErr) == vm.DRWADeterministic && !errors.Is(selectedErr, ErrFinalityImport) {
				// Default: a cause the replay did not class is neither its
				// refusal nor a known class; it stays node-local, never public.
				return vm.DRWALocalRecordFault("selected-meta replay unclassified cause", selectedErr)
			}
			return keepNodeLocalFault(selectedErr, ErrFinalityImport)
		}
		if err = release.VerifyNativeInitialExecutedRelease(candidate.clone()); err != nil {
			return err
		}
		if err = f.verifyNativeInitialShardHistoryData(header, candidate, predecessor); err != nil {
			return err
		}
		if err = release.VerifyNativeInitialExecutedRelease(candidate.clone()); err != nil {
			// The same observation passed above in this invocation on the
			// same committed data; a change is this node's own: node-local.
			return vm.DRWAContextChanged(err)
		}
	} else {
		if err = canonical.VerifyNativeInitialCanonicalHistory(candidate.clone()); err != nil {
			return err
		}
		if err = history.VerifyNativeInitialPlaneHistory(candidate.clone()); err != nil {
			return err
		}
	}
	// Retained selected committed-state absence is independently necessary.
	// Run it only after the authenticated release/history composition above,
	// so an unavailable prerequisite refuses before this expensive state walk.
	if err = f.verifyNativeInitialSelectedState(header, candidate); err != nil {
		return err
	}
	// The independent history owner does not itself establish that this
	// live execution store is subject to the exclusive native persistence
	// reservation. Require the actual classified store as well.
	if err = f.verifyNativeInitialProtection(); err != nil {
		return err
	}
	// Re-observe from the actual local native root, rather than accepting a
	// returned root or holding a stale candidate across a source call.
	if candidate.Shard != core.MetachainShardId {
		// Shard: every check below repeats one that already passed in this
		// invocation for the same header and committed data. A failure now
		// is this node's own state changing under the read (its prior
		// publication, identity record, retained trie or release owner):
		// node-local, never a public refusal.
		if err = f.reobserveNativeInitialPlane(header, candidate, shardRelease); err != nil {
			return vm.DRWAContextChanged(err)
		}
		return nil
	}
	return f.reobserveNativeInitialPlane(header, candidate, shardRelease)
}

func (f *FinalityImport) reobserveNativeInitialPlane(header *HeaderTimeContext, candidate NativeInitialPlaneBinding,
	shardRelease NativeInitialExecutedReleaseSource) error {
	after, err := f.nativeInitialCandidate(header)
	if err != nil {
		if candidate.Shard != core.MetachainShardId {
			return fmt.Errorf("%w: %w", ErrFinalityImport, err)
		}
		return err
	}
	after, err = f.bindInitialDeployment(after)
	if err != nil {
		return ErrFinalityImport
	}
	if after.Shard != core.MetachainShardId {
		after, err = f.bindNativeShardNetworkGenesis(after)
		if err != nil {
			return err
		}
		if err = f.verifyNativeShardInitialLocalGenesis(after); err != nil {
			return err
		}
	}
	if !candidate.equal(after) {
		return ErrFinalityImport
	}
	if shardRelease != nil {
		if err = shardRelease.VerifyNativeInitialExecutedRelease(candidate.clone()); err != nil {
			return err
		}
	}
	return nil
}

// NativeInitialMetaHistoryData binds the private committed-state verifier to
// the same original native finality source. Only the authoritative meta
// importer can supply it. This is data and live-store protection, not
// executable history: the source must independently establish that fact.
func (f *FinalityImport) NativeInitialMetaHistoryData(source FinalityEvidenceSource) func(NativeInitialPlaneBinding) error {
	if f == nil || f.args.SelfShardID != core.MetachainShardId || f.metaControlPrior == nil ||
		f.args.MetaControlInitial == nil || check.IfNil(source) ||
		reflect.TypeOf(source) != reflect.TypeOf(f.args.Source) || !reflect.TypeOf(source).Comparable() || source != f.args.Source {
		return nil
	}
	return func(candidate NativeInitialPlaneBinding) error {
		if candidate.Shard != core.MetachainShardId || f.verifyNativeInitialProtection() != nil {
			return ErrFinalityImport
		}
		bound, err := f.bindInitialDeployment(candidate)
		if err != nil || !bound.equal(candidate) {
			return ErrFinalityImport
		}
		input, reader := f.args.MetaControlInitial, f.metaControlPrior
		minimum := initialProgrammeMinimum(input.Minimum)
		if !minimum.valid() || input.DomainSource == nil || !bytes.Equal(input.DomainSource(), candidate.Domain) {
			return ErrFinalityImport
		}
		plane := append([]byte("NORMAL"), make([]byte, 8)...)
		plane = append(plane, minimum.releaseDigest[:]...)
		if !bytes.Equal(reader.codec.hasher.Compute(string(plane)), candidate.InitialCommitment) {
			return ErrFinalityImport
		}
		// Reopen exact accepted genesis, not configuration or current-root
		// data substituted for genesis. Selected history is verified below.
		err = reader.withNativeSystemTrie(candidate.GenesisRoot, true, func(tracker state.DataTrieTracker) error {
			actual, readErr := readMinimumGenesisItems(tracker.RetrieveValue)
			if readErr != nil {
				return readErr
			}
			if actual != minimum {
				return ErrFinalityImport
			}
			return reader.requireNativeInitialNonmembership(tracker)
		})
		if err != nil {
			return err
		}
		if err = f.verifyNativeInitialSelectedState(nil, candidate); err != nil {
			return err
		}
		after, err := f.bindInitialDeployment(candidate)
		if err != nil || !after.equal(candidate) || !bytes.Equal(input.DomainSource(), candidate.Domain) {
			return ErrFinalityImport
		}
		return f.verifyNativeInitialProtection()
	}
}

// verifyNativeInitialSelectedState uses only the existing native canonical
// path owner and this importer's exact local detached authenticated trie
// reader. Historical absence of the account or child is valid only under
// an independently selected complete retained root; the live prior reader
// still requires the actual current system account. A missing native node
// is not nonmembership. This only verifies committed state, not the
// historical non-deletion/no-reset invariant or local plane application.
func (f *FinalityImport) verifyNativeInitialSelectedState(header *HeaderTimeContext, candidate NativeInitialPlaneBinding) error {
	if f == nil || candidate.Shard != f.args.SelfShardID {
		return ErrFinalityImport
	}
	source, ok := f.args.Source.(NativeInitialPlaneSelectedStateSource)
	if !ok || check.IfNil(source) {
		return ErrFinalityImport
	}
	reader := f.holderPrior
	if candidate.Shard == core.MetachainShardId {
		reader = f.metaControlPrior
	}
	if reader == nil {
		return ErrFinalityImport
	}
	verify := func(root []byte, genesis bool) error {
		// Current selected root remains strict; meta genesis has a
		// separately required native minimum inventory. Historical empty
		// account/child is authenticated complete-state nonmembership.
		allowAbsent := !bytes.Equal(root, candidate.Root) && !(genesis && candidate.Shard == core.MetachainShardId)
		return vm.DRWAStoreFault(reader.withNativeSystemTrieMode(root, true, allowAbsent, reader.requireNativeInitialNonmembership))
	}
	if candidate.Shard != core.MetachainShardId {
		local, ok := f.args.Source.(NativeInitialOwnShardApplicabilitySource)
		if !ok || check.IfNil(local) {
			return ErrFinalityImport
		}
		return local.VerifyNativeInitialOwnShardApplicability(header, candidate.clone(), verify)
	}
	if checkpointed, ok := f.args.Source.(NativeInitialPlaneCheckpointedStateSource); ok {
		return checkpointed.VerifyNativeInitialPlaneSelectedState(candidate.clone(), verify)
	}
	return source.VerifyNativeInitialSelectedState(candidate.clone(), verify)
}

// verifyNativeInitialProtection is deliberately not an interface that an
// operation or foreign evidence source can implement. The live store is the
// real AccountsDB passed by the original classified block constructor.
func (f *FinalityImport) verifyNativeInitialProtection() error {
	if f == nil {
		return ErrFinalityImport
	}
	accounts, ok := f.args.Accounts.(*state.AccountsDB)
	if !ok || accounts == nil {
		return ErrFinalityImport
	}
	if err := accounts.VerifyDRWANetworkPlaneHeadProtection(); err != nil {
		// The exclusive reservation is installed on this node's own live
		// store at construction (EnforceDRWANetworkPlaneHead): node-local.
		return vm.DRWAKeepClass(err, vm.DRWAConfigFault("network plane head reservation", ErrFinalityImport, err))
	}
	return nil
}

// VerifyNativeMetaInitialPlane is the error-only predicate for the existing
// metachain activation owner. It never reads a supplied root or accepts a
// raw genesis state. It is intentionally closed until the actual native
// independent history/retention owner qualifies.
func (f *FinalityImport) VerifyNativeMetaInitialPlane(header *HeaderTimeContext) error {
	if f == nil || f.args.SelfShardID != core.MetachainShardId {
		return ErrFinalityImport
	}
	binding, err := f.nativeInitialCandidate(header)
	if err != nil {
		return err
	}
	return f.verifyNativeInitialPlane(header, binding)
}

// VerifyNativeShardInitialPlane is the INITIAL-specific check for the
// existing local applied-plane owner. It never substitutes for a runtime
// receipt. The current F07 token/CEB binding must refer to this very same
// native parent and domain; the independent history source establishes
// accepted genesis and local INITIAL applicability.
func (f *FinalityImport) VerifyNativeShardInitialPlane(header *HeaderTimeContext, holder HolderAppliedPlaneBinding) error {
	if f == nil || f.args.SelfShardID == core.MetachainShardId {
		return ErrFinalityImport
	}
	binding, err := f.nativeInitialCandidate(header)
	if err != nil {
		return err
	}
	if holder.Shard != binding.Shard || !bytes.Equal(holder.Predecessor, binding.Predecessor) ||
		!bytes.Equal(holder.PredecessorRoot, binding.Root) || !bytes.Equal(holder.NetworkDomain, binding.Domain) {
		return ErrFinalityImport
	}
	return f.verifyNativeInitialPlane(header, binding)
}

// nativeInitialHolderPlane is the classified F07 owner's INITIAL-only
// predicate, joined to the original native importer. It is not a runtime
// plane owner; any present runtime head or untyped plane request refuses.
type nativeInitialHolderPlane struct {
	finality *FinalityImport
}

func (p *nativeInitialHolderPlane) IsInterfaceNil() bool { return p == nil }

func (p *nativeInitialHolderPlane) VerifyHolderDecisionPlane([]byte, uint64) error {
	return ErrHolderDecisionAdmission
}

func (p *nativeInitialHolderPlane) VerifyNativeHolderAppliedPlane(header *HeaderTimeContext, binding HolderAppliedPlaneBinding) error {
	if p == nil || p.finality == nil {
		return ErrHolderDecisionAdmission
	}
	return p.finality.VerifyNativeShardInitialPlane(header, binding)
}

// BindNativeInitialPlane installs only the INITIAL check into the already
// classified original F07 owner. Missing qualified history still refuses;
// there is no runtime family or fallback. The original factory is its sole
// production installer, and the already bound importer cannot be exchanged.
func (a *HolderDecisionAdmission) BindNativeInitialPlane(owner *FinalityImport) error {
	if a == nil || owner == nil || owner.SelfShardID() == core.MetachainShardId {
		return ErrHolderDecisionAdmission
	}
	return a.install(owner, func() bool {
		if a.nativeCurrent == nil || a.finality != owner || a.plane != nil {
			return false
		}
		a.plane = &nativeInitialHolderPlane{finality: owner}
		return true
	})
}

// HasNonInitialPlaneOwner observes the actual construction binding, without
// qualifying or invoking a plane owner. This is an invalidation predicate
// only: absence of such an owner is not evidence of INITIAL history.
func (a *HolderDecisionAdmission) HasNonInitialPlaneOwner() bool {
	return a != nil && a.nonInitialPlane.Load()
}
