package drwa

import (
	"bytes"
	"context"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/errChan"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/state/parsers"
	"github.com/multiversx/mx-chain-go/trie/keyBuilder"
	"github.com/multiversx/mx-chain-go/vm"
)

func adminInventoryReadFault(kind string, err error) error {
	if vm.ClassOfDRWAError(err) == vm.DRWAPending {
		return err
	}
	return vm.DRWALocalRecordFault(kind, ErrSetupAdminState, err)
}

// NativeSetupAdminInventory is the pending Q9 B completeness construction.
// It reads a bounded complete native main trie at the store's own root, not
// a supplied list of holders or a caller-selected root. A successful scan
// establishes the assignment facts at that root, not a mutation fence or
// canonical remote finality. It is deliberately not a SetupPreSealAdminSource:
// the latter also requires the local mutation window to be closed.
//
// The bounds are explicit experimental inputs, not defaults or an admitted
// consensus gas schedule. On a larger (or uncommitted) trie this construction
// refuses. A maintained, fully qualified native role index is an alternative.
type NativeSetupAdminInventory struct {
	shard               *SetupShard
	maxLeaves, maxBytes uint64
}

func NewNativeSetupAdminInventory(shard *SetupShard, maxLeaves, maxBytes uint64) (*NativeSetupAdminInventory, error) {
	if shard == nil || maxLeaves == 0 || maxBytes == 0 {
		return nil, ErrSetupAdminState
	}
	return &NativeSetupAdminInventory{shard: shard, maxLeaves: maxLeaves, maxBytes: maxBytes}, nil
}

// SetNativeAdminInventory attaches the independent native completeness
// reader to this shard's actual pre-seal phase producer. Its proof is
// additional to, not a replacement for, the complete local fence source.
func (s *SetupShard) SetNativeAdminInventory(inventory *NativeSetupAdminInventory) error {
	if s == nil || inventory == nil || inventory.shard != s || s.nativeAdminInventory != nil {
		return ErrSetupShard
	}
	s.nativeAdminInventory = inventory
	return nil
}

// Verify reads all accounts, including those absent from the CEB, and all
// listed facts at the same native root. No writes, commits or root selection
// are made by the scanner.
func (i *NativeSetupAdminInventory) Verify(token []byte, epoch uint64, cebHash []byte) error {
	if i == nil || i.shard == nil {
		return ErrSetupAdminState
	}
	s := i.shard
	store := s.args.Accounts
	root, err := store.RootHash()
	if err != nil {
		return adminInventoryReadFault("setup admin inventory root", err)
	}
	if len(root) != s.codec.hasher.Size() {
		return ErrSetupAdminState
	}
	journal := store.JournalLen()
	if err = s.VerifyLocalSetupAdminFacts(token, epoch, cebHash); err != nil {
		return err
	}
	system, err := s.codec.state.systemAccount()
	if err != nil {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	}
	// Explicit absence of the independent native transfer-address locus.
	transfer, _, err := system.RetrieveValue(append([]byte(adminTransferRoleKeyPrefix), token...))
	if err != nil {
		return adminInventoryReadFault("setup admin transfer address", err)
	}
	if len(transfer) != 0 {
		return ErrSetupAdminState
	}
	body, err := s.codec.currentAdminBody(system, token, epoch, cebHash)
	if err != nil {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	}
	ceb, err := decodeCEB(s.codec, body)
	if err != nil {
		return ErrSetupAdminState
	}
	bindings, err := s.codec.decodeRoleBindings(ceb.tokenAdminRoleBindings)
	if err != nil {
		return ErrSetupAdminState
	}
	local := make(map[string]struct{})
	for _, binding := range bindings {
		for _, holder := range binding.holders {
			if s.args.Coordinator.ComputeId(holder) == s.args.Coordinator.SelfId() {
				local[string(holder)] = struct{}{}
			}
		}
	}
	// The private recreated trie has its own traversal close channel. An
	// interrupted or capped scan never establishes a complete inventory.
	snapshot, err := store.GetTrie(root)
	if err != nil {
		return adminInventoryReadFault("setup admin inventory trie", err)
	}
	if check.IfNil(snapshot) {
		return ErrSetupAdminState
	}
	snapshotRoot, err := snapshot.RootHash()
	if err != nil {
		return adminInventoryReadFault("setup admin inventory snapshot root", err)
	}
	if !bytes.Equal(snapshotRoot, root) {
		return ErrSetupAdminState
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	channels := &common.TrieIteratorChannels{LeavesChan: make(chan core.KeyValueHolder), ErrChan: errChan.NewErrChanWrapper()}
	err = snapshot.GetAllLeavesOnChannel(channels, ctx, root, keyBuilder.NewKeyBuilder(), parsers.NewMainTrieLeafParser())
	if err != nil {
		return adminInventoryReadFault("setup admin inventory leaves", err)
	}
	var leaves, used uint64
	seen := make(map[string]struct{}, len(local))
	refused := false
	var leafErr error
	for leaf := range channels.LeavesChan {
		if refused {
			continue // drain after cancellation, never abandon a producer
		}
		if leaf == nil || leaves == i.maxLeaves || uint64(len(leaf.Value())) > i.maxBytes-used ||
			uint64(len(leaf.Key())) > i.maxBytes-used-uint64(len(leaf.Value())) {
			refused = true
			cancel()
			continue
		}
		leaves++
		used += uint64(len(leaf.Value())) + uint64(len(leaf.Key()))
		if e := i.verifyLeaf(leaf.Key(), leaf.Value(), token, local, seen); e != nil {
			refused = true
			leafErr = e
			cancel()
		}
	}
	if leafErr != nil {
		return leafErr
	}
	if refused {
		return ErrSetupAdminState
	}
	if err = channels.ErrChan.ReadFromChanNonBlocking(); err != nil {
		return adminInventoryReadFault("setup admin inventory iterator", err)
	}
	if len(seen) != len(local) {
		return ErrSetupAdminState
	}
	after, err := store.RootHash()
	if err != nil {
		return adminInventoryReadFault("setup admin inventory final root", err)
	}
	if !bytes.Equal(after, root) || store.JournalLen() != journal {
		return ErrSetupAdminState
	}
	return nil
}

func (i *NativeSetupAdminInventory) verifyLeaf(key, value, token []byte, local, seen map[string]struct{}) error {
	s := i.shard
	// Native main-trie leaves are accounts or code entries. Refuse unknown
	// bytes; an undecodable account is not automatically classified as code.
	accountData := &accounts.UserAccountData{}
	if err := s.codec.marshaller.Unmarshal(accountData, value); err != nil || !bytes.Equal(accountData.Address, key) || len(key) != len(core.SystemAccountAddress) {
		code := &state.CodeEntry{}
		if err = s.codec.marshaller.Unmarshal(code, value); err != nil || len(code.Code) == 0 || code.NumReferences == 0 ||
			!bytes.Equal(s.codec.hasher.Compute(string(code.Code)), key) {
			return ErrSetupAdminState
		}
		raw, err := s.codec.marshaller.Marshal(code)
		if err != nil || !bytes.Equal(raw, value) {
			return ErrSetupAdminState
		}
		return nil
	}
	// The persisted account address is part of the authenticated leaf.
	a, err := s.args.Accounts.GetExistingAccount(key)
	u, ok := a.(state.UserAccountHandler)
	if err != nil {
		return adminInventoryReadFault("setup admin inventory account", err)
	}
	if !ok || check.IfNil(u) || !bytes.Equal(u.AddressBytes(), key) ||
		!bytes.Equal(u.GetRootHash(), accountData.RootHash) {
		return ErrSetupAdminState
	}
	_, listed := local[string(key)]
	if listed {
		if _, repeated := seen[string(key)]; repeated {
			return ErrSetupAdminState
		}
		seen[string(key)] = struct{}{}
	}
	if common.IsEmptyTrie(accountData.RootHash) {
		if listed {
			return ErrSetupAdminState
		}
		return nil
	}
	roles, _, err := u.RetrieveValue(append([]byte(adminRolesKeyPrefix), token...))
	if err != nil {
		return adminInventoryReadFault("setup admin inventory roles", err)
	}
	if listed != (len(roles) != 0) {
		return ErrSetupAdminState
	}
	return nil // listed role sets were independently checked above
}
