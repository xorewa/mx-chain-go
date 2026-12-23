package drwa

import (
	"bytes"
	"errors"
	"sync"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/state/disabled"
	"github.com/multiversx/mx-chain-go/state/trackableDataTrie"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The native chain pairs the executed predecessor header, hash and locally
// committed root under one owner lock. The result is separately rechecked.
// An external root, current query API, proof or transaction cannot select it.
type holderPriorChain interface {
	GetLastExecutedBlockHeaderAndInfo() (data.HeaderHandler, []byte, []byte)
	GetLastExecutionResult() data.BaseExecutionResultHandler
}

// holderPriorObservation is only a read from the authenticated native local
// execution parent. Neither non-membership nor an observed envelope establishes
// first-ever use, current canonical origin, accepted genesis inventory,
// complete historical retention, authority or admission.
type holderPriorObservation struct {
	predecessor, root   []byte
	encoded, commitment []byte
}

type holderPriorContext struct {
	executing, predecessor, root []byte
	promotions                   map[string][]holderPromotionObservation
}

type holderPromotionObservation struct {
	version, commitment, origin []byte
}

// holderPriorReader owns a read-only local observation for one native block.
// Its lifetime lock is independent of the importer's lock: a native registered
// class must not reenter the importer from an owned operation.
type holderPriorReader struct {
	mut        sync.RWMutex
	chain      holderPriorChain
	codec      *registrationRecords
	shard      uint32
	activation func(uint32, uint64) error
	flags      common.EnableEpochsHandler
	active     *holderPriorContext
	trieDepth  uint
}

func newHolderPriorReader(args ArgsFinalityImport) *holderPriorReader {
	if args.SelfShardID == core.MetachainShardId {
		return nil
	}
	if _, ok := args.Classes[holderProfileKeyPrefix].(*registeredHolderProfileClass); !ok {
		return nil
	}
	if _, ok := args.Classes[HolderDecisionKeyPrefix].(*registeredHolderDecisionClass); !ok {
		return nil
	}
	return newNativeExecutionPriorReader(args, args.HolderPriorChain, args.HolderPriorFlags)
}

// newNativeExecutionPriorReader is the one local execution-parent acquisition
// mechanism shared with the independently provisioned metachain control
// source. Neither source can choose the other shard or supply a root.
func newNativeExecutionPriorReader(args ArgsFinalityImport, nativeChain data.ChainHandler, flags common.EnableEpochsHandler) *holderPriorReader {
	chain, ok := nativeChain.(holderPriorChain)
	if !ok || check.IfNil(nativeChain) || args.Activation == nil || check.IfNil(flags) {
		return nil
	}
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.MaxRecordBytes)
	if err != nil {
		return nil
	}
	return &holderPriorReader{chain: chain, codec: codec, shard: args.SelfShardID, activation: args.Activation, flags: flags, trieDepth: args.RecipientProofTrieDepth}
}

// holderPriorRootError keeps a failed native root acquisition on the
// execution channel, preserving any existing classification and cause.
func holderPriorRootError(err error) error {
	if errors.Is(err, vm.ErrDRWAExecution) || errors.Is(err, vm.ErrDRWAValidatorSetUnavailable) {
		return err
	}
	return vm.DRWALocalRecordFault("holderPriorRootError", err)
}

// capture runs before importing any current block work, after the upstream
// native processor checked/recreated its accounts to the selected parent
// execution root. No caller-supplied root is accepted. A missing root or
// historical selection remains ordinary unavailable holder evidence. An
// actual live root-read failure, however, is a native execution error.
func (r *holderPriorReader) capture(header data.HeaderHandler, identity []byte) (*holderPriorContext, error) {
	if r == nil || check.IfNil(header) || header.GetShardID() != r.shard || header.GetNonce() == 0 ||
		len(identity) != r.codec.hasher.Size() || r.codec.state.accounts.JournalLen() != 0 {
		return nil, nil
	}
	actual, err := core.CalculateHash(r.codec.marshaller, r.codec.hasher, header)
	if err != nil || !bytes.Equal(actual, identity) {
		return nil, nil
	}
	prior, priorHash, root := r.chain.GetLastExecutedBlockHeaderAndInfo()
	priorHash, root = bytes.Clone(priorHash), bytes.Clone(root)
	if check.IfNil(prior) || !prior.IsHeaderV3() || prior.GetShardID() != r.shard ||
		prior.GetNonce() != header.GetNonce()-1 || !bytes.Equal(header.GetPrevHash(), priorHash) ||
		len(priorHash) != r.codec.hasher.Size() || len(root) != r.codec.hasher.Size() {
		return nil, nil
	}
	actual, err = core.CalculateHash(r.codec.marshaller, r.codec.hasher, prior)
	if err != nil || !bytes.Equal(actual, priorHash) {
		return nil, nil
	}
	result := r.chain.GetLastExecutionResult()
	if check.IfNil(result) || result.GetHeaderNonce() != prior.GetNonce() ||
		!bytes.Equal(result.GetHeaderHash(), priorHash) || !bytes.Equal(result.GetRootHash(), root) {
		return nil, nil
	}
	// The one store read of capture keeps its own error variable: it is
	// classed here and never joined with another condition (rule F). The
	// err of the hash comparisons around it is core.CalculateHash (marshal
	// and hash of an in-memory header, no store read).
	stateRoot, rootErr := r.codec.state.accounts.RootHash()
	if rootErr != nil {
		return nil, holderPriorRootError(rootErr)
	}
	if !bytes.Equal(stateRoot, root) || r.codec.state.accounts.JournalLen() != 0 {
		return nil, nil
	}
	after, afterHash, afterRoot := r.chain.GetLastExecutedBlockHeaderAndInfo()
	if check.IfNil(after) || after.GetNonce() != prior.GetNonce() || after.GetShardID() != r.shard ||
		!bytes.Equal(afterHash, priorHash) || !bytes.Equal(afterRoot, root) {
		return nil, nil
	}
	actual, err = core.CalculateHash(r.codec.marshaller, r.codec.hasher, after)
	if err != nil || !bytes.Equal(actual, priorHash) {
		return nil, nil
	}
	return &holderPriorContext{executing: bytes.Clone(identity), predecessor: priorHash, root: root}, nil
}

// retainPromotions snapshots only the existing native successful import
// observations, under the original importer lock before publication. No
// transaction writer or external observation can mutate the active snapshot.
func (p *holderPriorContext) retainPromotions(outputs []*vmcommon.VMOutput) {
	if p == nil {
		return
	}
	p.promotions = make(map[string][]holderPromotionObservation)
	for _, output := range outputs {
		if output == nil {
			continue
		}
		for _, log := range output.Logs {
			if log == nil || !bytes.Equal(log.Identifier, []byte(FinalHeadObservation)) ||
				!bytes.Equal(log.Address, core.SystemAccountAddress) || len(log.Topics) != 4 ||
				!bytes.HasPrefix(log.Topics[0], []byte(holderProfileKeyPrefix)) &&
					!bytes.HasPrefix(log.Topics[0], []byte(HolderDecisionKeyPrefix)) {
				continue
			}
			key := string(log.Topics[0])
			p.promotions[key] = append(p.promotions[key], holderPromotionObservation{
				version: bytes.Clone(log.Topics[1]), commitment: bytes.Clone(log.Topics[2]), origin: bytes.Clone(log.Topics[3]),
			})
		}
	}
}

// matchedPromotion uses the same private block-lifetime publication as the
// prior root; it cannot reenter the importer lock from an owned writer.
func (r *holderPriorReader) matchedPromotion(header *HeaderTimeContext, key, version, commitment, origin []byte) bool {
	if r == nil || header == nil {
		return false
	}
	r.mut.RLock()
	defer r.mut.RUnlock()
	identity, shard := header.HeaderIdentity()
	if r.active == nil || shard != r.shard || !bytes.Equal(identity, r.active.executing) {
		return false
	}
	observed := r.active.promotions[string(key)]
	return len(observed) == 1 && bytes.Equal(observed[0].version, version) &&
		bytes.Equal(observed[0].commitment, commitment) && bytes.Equal(observed[0].origin, origin)
}

func (r *holderPriorReader) publish(prior *holderPriorContext) {
	if r == nil {
		return
	}
	r.mut.Lock()
	defer r.mut.Unlock()
	r.active = prior
}

// withPriorSystemTrie opens the detached native execution-parent system data
// trie once. Only private, bounded native holder readers use it. The caller
// never supplies a root, and the live state remains unchanged.
func (r *holderPriorReader) withPriorSystemTrie(header *HeaderTimeContext, read func(state.DataTrieTracker) error) (holderPriorObservation, error) {
	return r.withPriorSystemTrieMode(header, false, read)
}

func (r *holderPriorReader) withPriorSystemTrieMode(header *HeaderTimeContext, authenticated bool, read func(state.DataTrieTracker) error) (holderPriorObservation, error) {
	return r.withPriorSystemTrieModeRead(header, authenticated, read, func(err error) error { return err })
}

// withPriorSystemTrieModeRead is withPriorSystemTrieMode with the caller's
// classification of the detached trie read alone; the activation and the
// context checks keep their own class.
func (r *holderPriorReader) withPriorSystemTrieModeRead(header *HeaderTimeContext, authenticated bool,
	read func(state.DataTrieTracker) error, classify func(error) error) (holderPriorObservation, error) {
	if r == nil || header == nil || read == nil {
		return holderPriorObservation{}, ErrHolderDecisionAdmission
	}
	var out holderPriorObservation
	r.mut.RLock()
	defer r.mut.RUnlock()
	identity, shard := header.HeaderIdentity()
	if r.active == nil {
		// No captured parent: a genuinely absent native result is an
		// unavailable parent, the same on every node
		// (TestQualR24PublishedHolderPriorRootErrorsSYNTHETIC).
		return holderPriorObservation{}, ErrHolderDecisionAdmission
	}
	if shard != r.shard || !bytes.Equal(identity, r.active.executing) {
		// The evaluated header of this operation is not the block this
		// node's prior reader captured: this node's own execution context
		// (S3), never a public refusal.
		return holderPriorObservation{}, vm.DRWAContextChanged(ErrHolderDecisionAdmission)
	}
	_, epoch, _, round, err := header.ExecutionCoordinates()
	if err != nil {
		return holderPriorObservation{}, err
	}
	if err = r.activation(epoch, round); err != nil {
		return holderPriorObservation{}, err
	}
	err = r.withNativeSystemTrie(r.active.root, authenticated, read)
	if err != nil {
		return holderPriorObservation{}, classify(err)
	}
	out.predecessor, out.root = bytes.Clone(r.active.predecessor), bytes.Clone(r.active.root)
	return out, nil
}

// withNativeSystemTrie is the single detached-trie decoder shared by the
// verified native selected-parent and canonical metachain genesis sources.
// Its root is private and must already be selected by one of those owners.
func (r *holderPriorReader) withNativeSystemTrie(root []byte, authenticated bool, read func(state.DataTrieTracker) error) error {
	return r.withNativeSystemTrieMode(root, authenticated, false, read)
}

// The accepted local shard genesis reader and the registry retention reader
// can select allowAbsentAccount: an authenticated content-addressed main trie
// may independently prove system-account absence. Current holder and
// network-genesis inventory reads continue to require the native account.
func (r *holderPriorReader) withNativeSystemTrieMode(root []byte, authenticated, allowAbsentAccount bool, read func(state.DataTrieTracker) error) error {
	return verifyReadOnlyNativeState([]state.AccountsAdapter{r.codec.state.accounts}, func() error {
		store := r.codec.state.accounts
		main, err := store.GetTrie(bytes.Clone(root))
		if err != nil {
			return err
		}
		if check.IfNil(main) {
			return ErrHolderDecisionAdmission
		}
		actualRoot, err := main.RootHash()
		if err != nil {
			return holderPriorRootError(err)
		}
		if !bytes.Equal(actualRoot, root) {
			// This node's trie storage opened another root for the selected
			// one: a local storage fault, never a fact of the chain.
			return vm.DRWALocalRecordFault("trie root", ErrHolderDecisionAdmission)
		}
		var verifiedStore *nativeInitialTrieStorage
		if authenticated {
			// The ordinary detached lookup trusts native storage.
			// INITIAL and current holder lineage additionally authenticate
			// every traversed node under its committed hash; an unavailable
			// retained node is never nonmembership. Reuse the actual
			// configured native trie depth, not a new bound.
			store := main.GetStorageManager()
			if check.IfNil(store) {
				return ErrFinalityImport
			}
			verifiedStore = &nativeInitialTrieStorage{StorageManager: store, hasher: r.codec.hasher}
			verified, e := trie.NewTrie(verifiedStore,
				r.codec.marshaller, r.codec.hasher, r.flags, r.trieDepth)
			if e != nil {
				return e
			}
			main, e = verified.Recreate(holders.NewDefaultRootHashesHolder(root))
			if e != nil {
				return e
			}
		}
		address := bytes.Clone(core.SystemAccountAddress)
		raw, _, err := main.Get(address)
		if err != nil {
			return err
		}
		if len(raw) == 0 {
			if authenticated && allowAbsentAccount {
				return nil
			}
			return ErrHolderDecisionAdmission
		}
		var account accounts.UserAccountData
		if err = r.codec.marshaller.Unmarshal(&account, raw); err != nil {
			return err
		}
		if !bytes.Equal(account.Address, address) {
			return ErrHolderDecisionAdmission
		}
		if authenticated && allowAbsentAccount && common.IsEmptyTrie(account.RootHash) {
			return nil
		}
		if len(account.RootHash) != r.codec.hasher.Size() {
			return ErrHolderDecisionAdmission
		}
		dataRoot := bytes.Clone(account.RootHash)
		child, err := main.Recreate(holders.NewDefaultRootHashesHolder(dataRoot))
		if err != nil {
			return err
		}
		if check.IfNil(child) {
			return ErrHolderDecisionAdmission
		}
		actualRoot, err = child.RootHash()
		if err != nil {
			return holderPriorRootError(err)
		}
		if !bytes.Equal(actualRoot, dataRoot) {
			return vm.DRWALocalRecordFault("data trie root", ErrHolderDecisionAdmission)
		}
		// Use the upstream data tracker on the detached historical trie only.
		// AccountsDB.GetAccountFromBytes loads/caches a live-address trie and
		// is not a historical account reader. The independent tracker avoids
		// altering current trie caches or collecting historical as current reads.
		tracker, err := trackableDataTrie.NewTrackableDataTrie(address, r.codec.hasher,
			r.codec.marshaller, r.flags, disabled.NewDisabledStateAccessesCollector())
		if err != nil {
			return err
		}
		tracker.SetDataTrie(child)
		err = read(tracker)
		if err != nil && verifiedStore != nil && verifiedStore.lastReadError != nil {
			// Upstream trie lookup formats the storage error as text. Retain
			// the actual error observed by this read-only adapter as a cause.
			return errors.Join(err, verifiedStore.lastReadError)
		}
		return err
	}, ErrHolderDecisionAdmission)
}

// requireNativeHolderItemNonmembership is a complete physical DATA check
// in the detached authenticated native system trie. The selected root may
// precede the current data-trie layout flags, so the usual logical lookup
// alone is not evidence of complete nonmembership. This is still a local
// observation; the independent accepted-history owner remains mandatory.
func (r *holderPriorReader) requireNativeHolderItemNonmembership(tracker state.DataTrieTracker, key []byte) error {
	tr, ok := tracker.DataTrie().(common.Trie)
	if !ok || check.IfNil(tr) {
		return ErrHolderDecisionAdmission
	}
	for _, physical := range [][]byte{key, r.codec.hasher.Compute(string(key))} {
		value, _, err := tr.Get(physical)
		if err != nil {
			return err
		}
		if len(value) != 0 {
			return ErrHolderDecisionAdmission
		}
	}
	return nil
}

func (r *holderPriorReader) read(header *HeaderTimeContext, logicalKey []byte) (holderPriorObservation, error) {
	return r.readMode(header, logicalKey, false)
}

// readMode retains the same local selected-parent and FINAL physical locator.
// Current admission additionally authenticates each native trie node rather
// than relying on ordinary detached storage availability.
func (r *holderPriorReader) readMode(header *HeaderTimeContext, logicalKey []byte, authenticated bool) (holderPriorObservation, error) {
	if r == nil || header == nil ||
		!bytes.HasPrefix(logicalKey, []byte(holderProfileKeyPrefix)) && !bytes.HasPrefix(logicalKey, []byte(HolderDecisionKeyPrefix)) {
		return holderPriorObservation{}, ErrHolderDecisionAdmission
	}
	records := &pendingFinalRecords{codec: r.codec}
	key, err := records.key("final", logicalKey)
	if err != nil {
		return holderPriorObservation{}, err
	}
	var encoded []byte
	out, err := r.withPriorSystemTrieMode(header, authenticated, func(tracker state.DataTrieTracker) error {
		value, _, err := tracker.RetrieveValue(key)
		if err != nil {
			return err
		}
		if len(value) > r.codec.maxBytes {
			return ErrHolderDecisionAdmission
		}
		if len(value) != 0 {
			if err = records.decode(value, logicalKey); err != nil {
				return err
			}
			encoded = bytes.Clone(value)
		} else if authenticated {
			return r.requireNativeHolderItemNonmembership(tracker, key)
		}
		return nil
	})
	if err != nil {
		return holderPriorObservation{}, err
	}
	if len(encoded) != 0 {
		out.encoded = encoded
		out.commitment = bytes.Clone(r.codec.hasher.Compute(string(encoded)))
	}
	return out, nil
}

// readPriorHolderFinal is private to the native holder classes. It returns a
// content-authenticated local read observation only; the independent proof owner remains
// responsible for accepted complete genesis/history, retention and canonicality.
func (f *FinalityImport) readPriorHolderFinal(header *HeaderTimeContext, logicalKey []byte) (holderPriorObservation, error) {
	if f == nil {
		return holderPriorObservation{}, ErrHolderDecisionAdmission
	}
	return f.holderPrior.readMode(header, bytes.Clone(logicalKey), true)
}
