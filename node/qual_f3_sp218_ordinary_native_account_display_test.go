package node_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	disabledHistory "github.com/multiversx/mx-chain-go/dblookupext/disabled"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/blockInfoProviders"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// Ordinary, local committed account data read through the production state
// repository and node projection. No transaction, protected key or execution.
func TestQualF3SP218OrdinaryNativeAccountDisplay(t *testing.T) {
	db := integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	pubkey := bytes.Repeat([]byte{0x35}, 32)
	emptyPubkey := bytes.Repeat([]byte{0x36}, 32)
	missingPubkey := bytes.Repeat([]byte{0x37}, 32)
	rawAccount, err := db.LoadAccount(pubkey)
	require.NoError(t, err)
	account := rawAccount.(state.UserAccountHandler)
	account.SetUserName([]byte("ordinary-reader"))
	account.IncreaseNonce(3)
	require.NoError(t, account.AddToBalance(big.NewInt(17)))
	ordinaryKey, ordinaryValue := []byte("display-label"), []byte("blue")
	require.NoError(t, account.SaveKeyValue(ordinaryKey, ordinaryValue))
	require.NoError(t, db.SaveAccount(account))
	emptyAccount, err := db.LoadAccount(emptyPubkey)
	require.NoError(t, err)
	require.NoError(t, emptyAccount.(state.UserAccountHandler).AddToBalance(big.NewInt(5)))
	require.NoError(t, db.SaveAccount(emptyAccount))
	root, err := db.Commit()
	require.NoError(t, err)

	const nonce = uint64(12)
	const epoch = uint32(3)
	header := &block.Header{Nonce: nonce, Epoch: epoch, Round: 15, RootHash: root}
	m := &marshal.GogoProtoMarshalizer{}
	encoded, err := m.Marshal(header)
	require.NoError(t, err)
	headerHash := blake2b.NewBlake2b().Compute(string(encoded))
	chain, err := blockchain.NewBlockChain(statusHandler.NewNilStatusHandler())
	require.NoError(t, err)
	require.NoError(t, chain.SetCurrentBlockHeaderAndRootHash(header, root))
	chain.SetCurrentBlockHeaderHash(headerHash)
	chain.SetLastExecutedBlockHeaderAndRootHash(header, headerHash, root)
	provider, err := blockInfoProviders.NewCurrentBlockInfo(chain)
	require.NoError(t, err)
	current, err := state.NewAccountsDBApi(db, provider)
	require.NoError(t, err)
	historical, err := state.NewAccountsDBApiWithHistory(db)
	require.NoError(t, err)
	repository, err := state.NewAccountsRepository(state.ArgsAccountsRepository{
		CurrentStateAccountsWrapper:    current,
		FinalStateAccountsWrapper:      current, // Unused by these ordinary local reads.
		HistoricalStateAccountsWrapper: historical,
	})
	require.NoError(t, err)

	// The retained header is owned by the real storage registry and ordinary
	// header unit; no mocked header result is returned to the node.
	store := dataRetriever.NewChainStorer()
	headerStore := testscommon.CreateMemUnit()
	t.Cleanup(func() { require.NoError(t, headerStore.Close()) })
	store.AddStorer(dataRetriever.GetHeadersDataUnit(0), headerStore)
	coreComponents := getDefaultCoreComponents()
	coreComponents.IntMarsh = m
	stateComponents := getDefaultStateComponents()
	stateComponents.AccountsRepo = repository
	dataComponents := getDefaultDataComponents()
	dataComponents.Store = store
	dataComponents.BlockChain = chain
	processComponents := getDefaultProcessComponents()
	processComponents.HistoryRepositoryInternal, err = disabledHistory.NewNilHistoryRepository()
	require.NoError(t, err)
	processComponents.ShardCoord, err = sharding.NewMultiShardCoordinator(1, 0)
	require.NoError(t, err)
	n, err := node.NewNode(node.WithCoreComponents(coreComponents),
		node.WithStateComponents(stateComponents), node.WithDataComponents(dataComponents),
		node.WithProcessComponents(processComponents))
	require.NoError(t, err)
	address, err := n.EncodeAddressPubkey(pubkey)
	require.NoError(t, err)
	emptyAddress, err := n.EncodeAddressPubkey(emptyPubkey)
	require.NoError(t, err)
	missingAddress, err := n.EncodeAddressPubkey(missingPubkey)
	require.NoError(t, err)

	expectedInfo := api.BlockInfo{Nonce: nonce, Hash: hex.EncodeToString(headerHash), RootHash: hex.EncodeToString(root)}
	expectedPairs := map[string]string{hex.EncodeToString(ordinaryKey): hex.EncodeToString(ordinaryValue)}
	// The already computed ordinary header is not yet in the read store.
	// Current account display is independent of that store; historical display
	// becomes available when the original bytes are put there.
	unavailable, info, err := n.GetAccount(address, api.AccountQueryOptions{BlockHash: headerHash})
	require.Error(t, err)
	require.Equal(t, api.AccountResponse{}, unavailable)
	require.Equal(t, api.BlockInfo{}, info)
	codeHash, info, err := n.GetCodeHash(address, api.AccountQueryOptions{BlockHash: headerHash})
	require.Error(t, err)
	require.Nil(t, codeHash)
	require.Equal(t, api.BlockInfo{}, info)
	require.NoError(t, headerStore.Put(headerHash, encoded))
	for _, opts := range []api.AccountQueryOptions{{}, {BlockHash: headerHash}} {
		got, info, err := n.GetAccount(address, opts)
		require.NoError(t, err)
		require.Equal(t, address, got.Address)
		require.Equal(t, "ordinary-reader", got.Username)
		require.Equal(t, "17", got.Balance)
		require.Equal(t, uint64(3), got.Nonce)
		require.Equal(t, expectedInfo, info)
		value, info, err := n.GetValueForKey(address, hex.EncodeToString(ordinaryKey), opts)
		require.NoError(t, err)
		require.Equal(t, hex.EncodeToString(ordinaryValue), value)
		require.Equal(t, expectedInfo, info)
		pairs, info, err := n.GetKeyValuePairs(address, opts, context.Background())
		require.NoError(t, err)
		require.Equal(t, expectedPairs, pairs)
		require.Equal(t, expectedInfo, info)
	}

	options := api.AccountQueryOptions{}
	balance, info, err := n.GetBalance(address, options)
	require.NoError(t, err)
	require.Equal(t, big.NewInt(17), balance)
	require.Equal(t, expectedInfo, info)
	username, info, err := n.GetUsername(address, options)
	require.NoError(t, err)
	require.Equal(t, "ordinary-reader", username)
	require.Equal(t, expectedInfo, info)
	codeHash, info, err = n.GetCodeHash(address, options)
	require.NoError(t, err)
	require.Empty(t, codeHash)
	require.Equal(t, expectedInfo, info)
	// An ordinary account without stored code has an empty code display.
	code, info := n.GetCode(codeHash, options)
	require.Empty(t, code)
	require.Equal(t, expectedInfo, info)
	pairs, info, err := n.GetKeyValuePairs(emptyAddress, options, context.Background())
	require.NoError(t, err)
	require.NotNil(t, pairs)
	require.Empty(t, pairs)
	require.Equal(t, expectedInfo, info)
	balance, info, err = n.GetBalance(missingAddress, options)
	require.NoError(t, err)
	require.Zero(t, balance.Sign())
	require.Equal(t, expectedInfo, info)
	// Ordinary empty-account and normal shard route availability, not a
	// token state transition or an assertion of metachain ownership.
	token, info, err := n.GetESDTData(missingAddress, "TOK-abcdef", 0, options)
	require.NoError(t, err)
	require.Zero(t, token.Value.Sign())
	require.Equal(t, expectedInfo, info)
	tokens, info, err := n.GetAllESDTTokens(missingAddress, options, context.Background())
	require.NoError(t, err)
	require.NotNil(t, tokens)
	require.Empty(t, tokens)
	require.Equal(t, expectedInfo, info)
	issued, err := n.GetAllIssuedESDTs(core.FungibleESDT, context.Background())
	require.ErrorIs(t, err, node.ErrMetachainOnlyEndpoint)
	require.Nil(t, issued)
	registered, info, err := n.GetNFTTokenIDsRegisteredByAddress(address, options, context.Background())
	require.ErrorIs(t, err, node.ErrMetachainOnlyEndpoint)
	require.Nil(t, registered)
	require.Equal(t, api.BlockInfo{}, info)

	withKeys := api.AccountQueryOptions{WithKeys: true}
	got, info, err := n.GetAccountWithKeys(address, withKeys, context.Background())
	require.NoError(t, err)
	require.Equal(t, expectedPairs, got.Pairs)
	require.Equal(t, expectedInfo, info)
	got, info, err = n.GetAccountWithKeys(emptyAddress, withKeys, context.Background())
	require.NoError(t, err)
	require.Empty(t, got.Pairs)
	require.Equal(t, expectedInfo, info)

	rootAfterReads, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, rootAfterReads)
	persisted, err := db.GetExistingAccount(pubkey)
	require.NoError(t, err)
	require.Equal(t, uint64(3), persisted.GetNonce())
}
