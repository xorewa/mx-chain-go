//go:build drwa_op02_qualification

package processing

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
)

type op02ColdReadArgs struct {
	Native        op02ColdNativeArgs
	Accounts      *state.AccountsDB
	PubkeyConv    core.PubkeyConverter
	Shards        uint32
	Flags         common.EnableEpochsHandler
	Minimum       config.DRWAMinimumGenesis
	ProfileParams *config.DRWAProfileParams
	Exclusions    common.RoundExclusionHandler
	TrieDepth     uint
	Activation    func(uint32, uint64) error
	ReleaseCheck  func() bool
}

type op02ColdObservation struct {
	S, BReg, Parent, ParentRoot         []byte
	SelectedMetaPredecessor             []byte
	ProfileDigest                       [32]byte
	Domain, MetaGenesis                 []byte
	ProofRoot, ProofChildRoot, ProofKey []byte
	AccountProof, DataProof             [][]byte
}

// op02ColdRead invokes the same selected-meta and full native INITIAL readers
// used by the node. The only supplied identities are S, B_reg and the pinned
// genesis; P, the parent root and the active profile are derived from the
// stopped copy. A missing/pruned record returns an error, not a partial pass.
func op02ColdRead(a op02ColdReadArgs) (op02ColdObservation, error) {
	var none op02ColdObservation
	if a.Accounts == nil || check.IfNil(a.PubkeyConv) || a.Shards == 0 || check.IfNil(a.Flags) || check.IfNil(a.Exclusions) ||
		a.Activation == nil || a.ReleaseCheck == nil ||
		!a.ReleaseCheck() || a.TrieDepth == 0 {
		return none, errOP02ColdCopy
	}
	selected, err := op02ColdSelectedHeaders(a.Native.Storage, a.Native.Marshaller,
		a.Native.Hasher, a.Native.Selection)
	if err != nil {
		return none, err
	}
	a.Native.Headers = selected
	source, binding, err := op02ColdNativeSource(a.Native)
	if err != nil {
		return none, err
	}
	chain, ok := source.history.chain.(data.ChainHandler)
	if !ok || a.Native.Identity == nil || !bytes.Equal(binding.Domain, a.Native.Identity.Domain()) {
		return none, errOP02ColdCopy
	}
	stateRoot, err := a.Accounts.RootHash()
	if err != nil || !bytes.Equal(stateRoot, binding.Root) || a.Accounts.JournalLen() != 0 {
		return none, errOP02ColdCopy
	}
	source.executedRelease = a.ReleaseCheck
	domain := a.Native.Identity.Domain()
	owner, read, err := drwa.NewOP02ColdInitialReader(drwa.ArgsFinalityImport{
		Accounts: a.Accounts, Marshaller: a.Native.Marshaller, Hasher: a.Native.Hasher,
		SelfShardID: a.Native.Selection.Shard, Source: source,
		Validator: a.Native.Validator, Proofs: &op02ColdProofRefusal{},
		Integrity: a.Native.Integrity, Exclusions: a.Exclusions,
		MaxRecordBytes: a.Native.RecordBytes, Activation: a.Activation,
		HolderPriorChain: chain, HolderPriorFlags: a.Flags,
		HolderPriorDomain: func() []byte { return bytes.Clone(domain) },
		MetaControlInitial: &drwa.ArgsMetaControlInitial{
			Minimum: a.Minimum, ProfileParams: a.ProfileParams,
			DomainSource: func() []byte { return bytes.Clone(domain) }, ChainID: bytes.Clone(a.Native.Selection.ChainID),
		},
		InitialPlaneDeploymentIdentity: func() *drwa.DeploymentIdentity { return a.Native.Identity },
		RecipientEvidenceBytes:         a.Native.Selection.MaxReadBytes,
		RecipientProofTrieDepth:        a.TrieDepth,
	})
	if err != nil {
		return none, err
	}
	if err = owner.BeginOP02ColdRead(selected.S, a.Native.Selection.S); err != nil {
		return none, err
	}
	defer owner.EndBlock(false)
	validate := func() error {
		if !a.ReleaseCheck() || a.Accounts.JournalLen() != 0 {
			return errOP02ColdCopy
		}
		current, e := op02ColdSelectedHeaders(a.Native.Storage, a.Native.Marshaller,
			a.Native.Hasher, a.Native.Selection)
		if e != nil || !bytes.Equal(current.ParentHash, selected.ParentHash) ||
			!bytes.Equal(current.S.GetPrevHash(), selected.S.GetPrevHash()) {
			return errOP02ColdCopy
		}
		root, e := a.Accounts.RootHash()
		if e != nil || !bytes.Equal(root, binding.Root) {
			return errOP02ColdCopy
		}
		return nil
	}
	if err = validate(); err != nil {
		return none, err
	}
	native, err := op02ColdHook(a.Accounts, a.Native.Storage, chain, a.PubkeyConv,
		a.Native.Marshaller, a.Native.Hasher, a.Flags, a.Shards, a.Native.Selection.Shard,
		func(epoch uint32, round uint64) bool { return a.Activation(epoch, round) == nil })
	if err != nil {
		return none, err
	}
	defer native.Close()
	sourceTime, err := drwaHeaderTimeSource(native, a.Accounts)
	if err != nil {
		return none, err
	}
	install, end, err := native.BeginDRWAHeaderEvaluationForHeader(selected.S)
	if err != nil {
		return none, err
	}
	defer end()
	if err = install(selected.S); err != nil {
		return none, err
	}
	context, err := sourceTime.EvaluatedHeaderTimeContext()
	if err != nil || validate() != nil {
		return none, errOP02ColdCopy
	}
	progress := source.retention.store.(*op02ColdProgress)
	predecessor, err := op02ColdSelectedMeta(source, progress, binding, selected.S.GetNonce())
	if err != nil {
		return none, err
	}
	// The metachain predecessor is a retained native header, never a supplied
	// profile or a hash printed by the live tracker.
	metaRaw, err := source.RetainedMetaHeader(predecessor)
	if err != nil || !bytes.Equal(a.Native.Hasher.Compute(string(metaRaw)), predecessor) {
		return none, errOP02ColdCopy
	}
	profile, err := op02ColdInitialProfile(read, context, progress, selected.S.GetNonce(), a.Native.Selection.MaxReadBytes)
	if err != nil || profile != a.Minimum.ProfileDigest || validate() != nil {
		return none, errors.Join(errOP02ColdCopy, err)
	}
	proof, err := op02ColdPortableProof(a.Accounts, a.Native.Marshaller, a.Native.Hasher,
		binding.GenesisRoot, []byte(core.ProtectedKeyPrefix+"DRWA@profile@minimum"), a.Native.Selection.MaxReadBytes)
	if err != nil || validate() != nil {
		return none, errors.Join(errOP02ColdCopy, err)
	}
	return op02ColdObservation{S: bytes.Clone(a.Native.Selection.S), BReg: bytes.Clone(a.Native.Selection.BReg),
		Parent: bytes.Clone(binding.Predecessor), ParentRoot: bytes.Clone(binding.Root),
		SelectedMetaPredecessor: bytes.Clone(predecessor), ProfileDigest: profile,
		Domain: bytes.Clone(domain), MetaGenesis: a.Native.Identity.GenesisHash(),
		ProofRoot: proof.Root, ProofChildRoot: proof.ChildRoot, ProofKey: proof.PhysicalKey,
		AccountProof: proof.Account, DataProof: proof.Data}, nil
}

func op02ColdSelectedMeta(source *drwaFinalityEvidence, progress *op02ColdProgress,
	binding drwa.NativeInitialPlaneBinding,
	nonce uint64) ([]byte, error) {
	maxInt := int(^uint(0) >> 1)
	if nonce >= uint64(maxInt-1) {
		return nil, errOP02ColdCopy
	}
	for attempt := uint64(0); attempt <= nonce; attempt++ {
		before := progress.digest()
		needsResume := op02ColdNeedsResume(source)
		predecessor, err := source.NativeSelectedMetaPredecessor(binding)
		if err == nil {
			return predecessor, nil
		}
		if !errors.Is(err, drwa.ErrFinalityImport) ||
			(before == progress.digest() && needsResume == op02ColdNeedsResume(source)) {
			return nil, err
		}
	}
	return nil, errOP02ColdCopy
}

func op02ColdNeedsResume(source *drwaFinalityEvidence) bool {
	source.selectedMetaReplayMu.Lock()
	defer source.selectedMetaReplayMu.Unlock()
	return source.selectedMetaNeedsResume
}

func op02ColdInitialProfile(read func(*drwa.HeaderTimeContext) ([32]byte, error),
	context *drwa.HeaderTimeContext, progress *op02ColdProgress,
	nonce uint64, maxBytes int) ([32]byte, error) {
	var none [32]byte
	maxInt := int(^uint(0) >> 1)
	if read == nil || context == nil || progress == nil || nonce >= uint64(maxInt/4) ||
		maxBytes <= 0 || maxBytes/32 > maxInt/4 {
		return none, errOP02ColdCopy
	}
	// Three full-depth local modes plus selected metachain history. A cursor
	// cannot advance more times than the selected nonce span and the admitted
	// byte budget; exhausted work remains unavailable, never a positive read.
	limit := int(3*(nonce+1)) + maxBytes/32
	for attempt := 0; attempt < limit; attempt++ {
		before := progress.digest()
		profile, err := read(context)
		if err == nil {
			return profile, nil
		}
		if !errors.Is(err, drwa.ErrFinalityImport) || before == progress.digest() {
			return none, err
		}
	}
	return none, errOP02ColdCopy
}
