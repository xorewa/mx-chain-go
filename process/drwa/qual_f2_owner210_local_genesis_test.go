package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/stretchr/testify/require"
)

// Ordinary retained-state faults only. No data, proof or source is
// manufactured; these wrappers can only withhold or choose an already
// existing local view and cannot produce successful INITIAL.
type owner210LocalGenesisChange struct {
	data.ChainHandler
	change func()
	reads  int
}

func (c *owner210LocalGenesisChange) GetGenesisHeader() data.HeaderHandler {
	c.reads++
	if c.reads == 2 {
		c.change()
	}
	return c.ChainHandler.GetGenesisHeader()
}

type owner210LocalTrieRead struct {
	state.AccountsAdapter
	trie common.Trie
}

func (r *owner210LocalTrieRead) GetTrie([]byte) (common.Trie, error) { return r.trie, nil }

type owner210MissingHistoricalChild struct {
	common.StorageManager
	missing []byte
}

var errOwner210HistoricalChildUnavailable = errors.New("ordinary retained child unavailable")

func (s *owner210MissingHistoricalChild) Get(key []byte) ([]byte, error) {
	if bytes.Equal(key, s.missing) {
		return nil, errOwner210HistoricalChildUnavailable
	}
	return s.StorageManager.Get(key)
}
func (s *owner210MissingHistoricalChild) GetFromCurrentEpoch(key []byte) ([]byte, error) {
	if bytes.Equal(key, s.missing) {
		return nil, errOwner210HistoricalChildUnavailable
	}
	return s.StorageManager.GetFromCurrentEpoch(key)
}

type owner210LocalTrieStorageRead struct {
	common.Trie
	store common.StorageManager
}

func (t *owner210LocalTrieStorageRead) GetStorageManager() common.StorageManager { return t.store }

// A read outage at an otherwise retained native root must not become a
// successful empty account observation in the ordinary historical reader.
type owner210UnavailableAccountRead struct{ common.Trie }

func (t *owner210UnavailableAccountRead) Get(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, core.SystemAccountAddress) {
		return nil, 0, errOwner210HistoricalChildUnavailable
	}
	return t.Trie.Get(key)
}

// Actual native local genesis header and trie component, not a real
// network admission. A legitimately absent system account or empty child
// at local genesis is different from an unavailable current holder record.
func TestQualF2Owner210OwnShardGenesisNativeNonmembership(t *testing.T) {
	cfg, backing := qualContainmentArgs(t)
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	store := &qualNativeStore{AccountsAdapter: db, backing: backing}
	ordinary, err := db.LoadAccount(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	ordinary.IncreaseNonce(1)
	require.NoError(t, db.SaveAccount(ordinary))
	absent, err := db.Commit()
	require.NoError(t, err)
	system, err := db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	system.IncreaseNonce(1)
	require.NoError(t, db.SaveAccount(system))
	empty, err := db.Commit()
	require.NoError(t, err)
	system, err = db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary genesis data"), []byte("native")))
	require.NoError(t, db.SaveAccount(system))
	present, err := db.Commit()
	require.NoError(t, err)
	require.NotEqual(t, absent, present)
	store = qualSP224Reopen(t, store)
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	_, flags := qualHeaderTimeOwnerAndFlags(t)
	codec, err := newRegistrationRecords(store, cfg.Marshaller, cfg.Hasher, 4096)
	require.NoError(t, err)
	owner := &FinalityImport{args: ArgsFinalityImport{SelfShardID: 1, HolderPriorChain: chain},
		holderPrior: &holderPriorReader{chain: chain, codec: codec, shard: 1, flags: flags, trieDepth: 5}}
	candidate := NativeInitialPlaneBinding{Shard: 1}
	selectGenesis := func(root []byte, shard uint32) {
		header := &block.Header{ShardID: shard, RootHash: root}
		hash, e := core.CalculateHash(cfg.Marshaller, cfg.Hasher, header)
		require.NoError(t, e)
		require.NoError(t, chain.SetGenesisHeader(header))
		chain.SetGenesisHeaderHash(hash)
	}
	for _, root := range [][]byte{absent, empty, present} {
		selectGenesis(root, 1)
		require.NoError(t, owner.verifyNativeShardInitialLocalGenesis(candidate))
	}
	// The ordinary authenticated holder decoder still requires its current
	// native system account; the local genesis-only mode is not a fallback.
	require.ErrorIs(t, owner.holderPrior.withNativeSystemTrie(absent, true, owner.holderPrior.requireNativeInitialNonmembership), ErrHolderDecisionAdmission)
	require.ErrorIs(t, owner.holderPrior.withNativeSystemTrieMode(absent, false, true, owner.holderPrior.requireNativeInitialNonmembership), ErrHolderDecisionAdmission)
	chain.SetGenesisHeaderHash(nil)
	require.ErrorIs(t, owner.verifyNativeShardInitialLocalGenesis(candidate), ErrFinalityImport)
	selectGenesis(present, 0)
	require.ErrorIs(t, owner.verifyNativeShardInitialLocalGenesis(candidate), ErrFinalityImport)
	selectGenesis(present, 1)
	chain.SetGenesisHeaderHash(bytes.Clone(absent))
	require.ErrorIs(t, owner.verifyNativeShardInitialLocalGenesis(candidate), ErrFinalityImport)
	require.ErrorIs(t, (*FinalityImport)(nil).verifyNativeShardInitialLocalGenesis(candidate), ErrFinalityImport)
	selectGenesis(present, 1)
	change := &owner210LocalGenesisChange{ChainHandler: chain, change: func() { selectGenesis(absent, 1) }}
	owner.args.HolderPriorChain = change
	require.ErrorIs(t, owner.verifyNativeShardInitialLocalGenesis(candidate), ErrFinalityImport)
	require.Equal(t, 2, change.reads)
	selectGenesis(present, 1)
	storedHash := bytes.Clone(chain.GetGenesisHeaderHash())
	change = &owner210LocalGenesisChange{ChainHandler: chain, change: func() {
		require.NoError(t, chain.SetGenesisHeader(&block.Header{ShardID: 1, RootHash: present, Round: 1}))
		chain.SetGenesisHeaderHash(storedHash)
	}}
	owner.args.HolderPriorChain = change
	require.ErrorIs(t, owner.verifyNativeShardInitialLocalGenesis(candidate), ErrFinalityImport)
	require.Equal(t, 2, change.reads)
	owner.args.HolderPriorChain = chain
	selectGenesis(present, 1)
	nativeTrie, err := store.GetTrie(present)
	require.NoError(t, err)
	different, err := store.GetTrie(absent)
	require.NoError(t, err)
	owner.holderPrior.codec.state.accounts = &owner210LocalTrieRead{AccountsAdapter: store}
	require.ErrorIs(t, owner.verifyNativeShardInitialLocalGenesis(candidate), ErrHolderDecisionAdmission)
	owner.holderPrior.codec.state.accounts = &owner210LocalTrieRead{AccountsAdapter: store, trie: different}
	require.ErrorIs(t, owner.verifyNativeShardInitialLocalGenesis(candidate), ErrHolderDecisionAdmission)
	owner.holderPrior.codec.state.accounts = &owner210LocalTrieRead{AccountsAdapter: store,
		trie: &owner210UnavailableAccountRead{Trie: nativeTrie}}
	require.ErrorIs(t, owner.holderPrior.withNativeSystemTrie(present, false, owner.holderPrior.requireNativeInitialNonmembership), errOwner210HistoricalChildUnavailable)
	owner.holderPrior.codec.state.accounts = store
	require.ErrorIs(t, owner.holderPrior.withNativeSystemTrie(empty, true, owner.holderPrior.requireNativeInitialNonmembership), ErrHolderDecisionAdmission)
	raw, _, err := nativeTrie.Get(core.SystemAccountAddress)
	require.NoError(t, err)
	var systemData accounts.UserAccountData
	require.NoError(t, cfg.Marshaller.Unmarshal(&systemData, raw))
	require.NotEmpty(t, systemData.RootHash)
	unavailable := &owner210MissingHistoricalChild{StorageManager: nativeTrie.GetStorageManager(), missing: bytes.Clone(systemData.RootHash)}
	owner.holderPrior.codec.state.accounts = &owner210LocalTrieRead{AccountsAdapter: store,
		trie: &owner210LocalTrieStorageRead{Trie: nativeTrie, store: unavailable}}
	require.ErrorContains(t, owner.verifyNativeShardInitialLocalGenesis(candidate), errOwner210HistoricalChildUnavailable.Error())
	owner.holderPrior.codec.state.accounts = store
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, present, after)
	require.Zero(t, store.JournalLen())
}
