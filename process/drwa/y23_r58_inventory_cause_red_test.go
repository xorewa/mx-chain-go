package drwa

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	triestub "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/multiversx/mx-chain-go/vm"
)

var errY23InventoryRead = errors.New("synthetic inventory read fault")

type y23InventoryAccount struct {
	state.UserAccountHandler
	key []byte
}

func (a *y23InventoryAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, a.key) {
		return nil, 0, errY23InventoryRead
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

type y23InventoryStore struct {
	state.AccountsAdapter
	accountKey, readKey []byte
	trie                common.Trie
	trieErr             error
	rootFaultAt, roots  int
}

func (s *y23InventoryStore) GetExistingAccount(key []byte) (vmcommon.AccountHandler, error) {
	if bytes.Equal(key, s.accountKey) {
		return nil, errY23InventoryRead
	}
	a, err := s.AccountsAdapter.GetExistingAccount(key)
	if err != nil || !bytes.Equal(key, core.SystemAccountAddress) && len(s.readKey) == 0 {
		return a, err
	}
	if len(s.readKey) != 0 {
		if u, ok := a.(state.UserAccountHandler); ok {
			return &y23InventoryAccount{UserAccountHandler: u, key: s.readKey}, nil
		}
	}
	return a, nil
}
func (s *y23InventoryStore) RootHash() ([]byte, error) {
	s.roots++
	if s.roots == s.rootFaultAt {
		return nil, errY23InventoryRead
	}
	return s.AccountsAdapter.RootHash()
}
func (s *y23InventoryStore) GetTrie(root []byte) (common.Trie, error) {
	if s.trieErr != nil {
		return nil, s.trieErr
	}
	if s.trie != nil {
		return s.trie, nil
	}
	return s.AccountsAdapter.GetTrie(root)
}

func y23InventoryFixture(t *testing.T) (*sp238SNode, *NativeSetupAdminInventory, []byte, []byte) {
	t.Helper()
	token := []byte(sp238SToken)
	ceb := sp238NewCEB(t, string(token), 1, "preserve-and-close", func(b *cebBody) {
		b.tokenType = uint32(core.Fungible)
		b.supplyOrigin, b.supplyOriginShard = sp232Holder(1, 0x61), 1
		b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{core.ESDTRoleLocalMint: {b.supplyOrigin}}, core.ESDTRoleLocalMint)
	})
	n := sp238SShard(t, 0, ceb, qualRecordFrame(token, sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("ready"))))
	setup := n.withSetup()
	sp238Put(t, n.store, shardMemberKey(token), []byte{1})
	sp238Put(t, n.store, append([]byte(adminTokenKeyPrefix), token...), []byte{0, 1})
	_, err := n.store.Commit()
	require.NoError(t, err)
	inventory, err := NewNativeSetupAdminInventory(setup, 32, 1<<20)
	require.NoError(t, err)
	require.NoError(t, inventory.Verify(token, 1, ceb.hash))
	return n, inventory, token, ceb.hash
}

func TestY23R58InventoryReadCauses(t *testing.T) {
	for _, name := range []string{"transfer", "get trie", "snapshot root", "start leaves", "iterator", "final root"} {
		t.Run(name, func(t *testing.T) {
			n, inventory, token, hash := y23InventoryFixture(t)
			s := &y23InventoryStore{AccountsAdapter: n.store}
			root, err := n.store.RootHash()
			require.NoError(t, err)
			switch name {
			case "transfer":
				s.readKey = append([]byte(adminTransferRoleKeyPrefix), token...)
			case "get trie":
				s.trieErr = errY23InventoryRead
			case "snapshot root":
				s.trie = &triestub.TrieStub{RootCalled: func() ([]byte, error) { return nil, errY23InventoryRead }}
			case "start leaves":
				s.trie = &triestub.TrieStub{RootCalled: func() ([]byte, error) { return root, nil }, GetAllLeavesOnChannelCalled: func(*common.TrieIteratorChannels, context.Context, []byte, common.KeyBuilder, common.TrieLeafParser) error {
					return errY23InventoryRead
				}}
			case "iterator":
				s.trie = &triestub.TrieStub{RootCalled: func() ([]byte, error) { return root, nil }, GetAllLeavesOnChannelCalled: func(ch *common.TrieIteratorChannels, _ context.Context, _ []byte, _ common.KeyBuilder, _ common.TrieLeafParser) error {
					ch.ErrChan.WriteInChanNonBlocking(errY23InventoryRead)
					close(ch.LeavesChan)
					return nil
				}}
			case "final root":
				s.rootFaultAt = 2
				s.trie = &triestub.TrieStub{RootCalled: func() ([]byte, error) { return root, nil }, GetAllLeavesOnChannelCalled: func(ch *common.TrieIteratorChannels, _ context.Context, _ []byte, _ common.KeyBuilder, _ common.TrieLeafParser) error {
					close(ch.LeavesChan)
					return nil
				}}
			}
			old := inventory.shard.args.Accounts
			oldCodec := inventory.shard.codec.state.accounts
			inventory.shard.args.Accounts, inventory.shard.codec.state.accounts = s, s
			err = inventory.Verify(token, 1, hash)
			inventory.shard.args.Accounts, inventory.shard.codec.state.accounts = old, oldCodec
			require.ErrorIs(t, err, errY23InventoryRead)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}

func TestY23R58InventoryLeafReadCauses(t *testing.T) {
	for _, name := range []string{"account", "roles"} {
		t.Run(name, func(t *testing.T) {
			n, inventory, token, _ := y23InventoryFixture(t)
			key := sp232Holder(0, 0x67)
			a, err := n.store.LoadAccount(key)
			require.NoError(t, err)
			require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary-key"), []byte{1}))
			require.NoError(t, n.store.SaveAccount(a))
			_, err = n.store.Commit()
			require.NoError(t, err)
			u := a.(state.UserAccountHandler)
			raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&accounts.UserAccountData{Address: key, RootHash: u.GetRootHash()})
			require.NoError(t, err)
			s := &y23InventoryStore{AccountsAdapter: n.store}
			if name == "account" {
				s.accountKey = key
			} else {
				s.readKey = append([]byte(adminRolesKeyPrefix), token...)
			}
			old := inventory.shard.args.Accounts
			inventory.shard.args.Accounts = s
			err = inventory.verifyLeaf(key, raw, token, nil, map[string]struct{}{})
			inventory.shard.args.Accounts = old
			require.ErrorIs(t, err, errY23InventoryRead)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}
