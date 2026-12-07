package transactionAPI

import (
	"bytes"
	"encoding/hex"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/txcachemocks/mempool"
	"github.com/multiversx/mx-chain-go/txcache"
	"github.com/stretchr/testify/require"
)

// Local ordinary account and proposal-cache fixture. Virtual nonce is a
// display of the native tracker's derived data, not a network commitment
// or settlement assertion.
func TestQualF3SP218OrdinaryVirtualNonceNativeReadback(t *testing.T) {
	const shard = uint32(1)
	addr, recipient := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x33}, 32)
	accounts := integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	account, err := accounts.LoadAccount(addr)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	user.IncreaseNonce(11)
	require.NoError(t, user.AddToBalance(big.NewInt(1_000_000_000_000_000_000)))
	require.NoError(t, accounts.SaveAccount(user))
	root, err := accounts.Commit()
	require.NoError(t, err)
	provider, err := state.NewAccountsEphemeralProvider(accounts)
	require.NoError(t, err)

	cache, err := txcache.NewTxCache(txcache.ConfigSourceMe{
		Name: "ordinary query", NumChunks: 4, NumBytesThreshold: 1_048_576,
		NumBytesPerSenderThreshold: 1_048_576, CountThreshold: math.MaxUint32,
		CountPerSenderThreshold: math.MaxUint32, NumItemsToPreemptivelyEvict: 1,
		TxCacheBoundsConfig: config.TxCacheBoundsConfig{MaxNumBytesPerSenderUpperBound: 33_554_432, MaxTrackedBlocks: 10},
	}, mempool.NewMempoolHostMock(), shard)
	require.NoError(t, err)
	chain, err := blockchain.NewBlockChain(statusHandler.NewNilStatusHandler())
	require.NoError(t, err)
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	addressText, err := converter.Encode(addr)
	require.NoError(t, err)
	args := createMockArgAPITransactionProcessor()
	args.AddressPubKeyConverter, args.ChainHandler = converter, chain
	args.ShardCoordinator, err = sharding.NewMultiShardCoordinator(2, shard)
	require.NoError(t, err)
	require.Equal(t, shard, args.ShardCoordinator.ComputeId(addr))
	args.DataPool = &dataRetrieverMock.PoolsHolderStub{
		TransactionsCalled: func() dataRetriever.ShardedDataCacherNotifier {
			return &testscommon.ShardedDataStub{ShardDataStoreCalled: func(id string) storage.Cacher {
				require.Equal(t, process.ShardCacherIdentifier(shard, shard), id)
				return cache
			}}
		},
	}
	proc, err := NewAPITransactionProcessor(args)
	require.NoError(t, err)
	// At ordinary startup, there is no virtual nonce for an unseen account
	// in the proposal tracker. The account's actual stored nonce is distinct.
	observed, err := proc.GetVirtualNonce(addressText)
	require.Error(t, err)
	require.Nil(t, observed)
	last, err := proc.GetLastPoolNonceForSender(addressText)
	require.ErrorIs(t, err, ErrCannotRetrieveTransactions)
	require.Zero(t, last)
	gaps, err := proc.GetTransactionsPoolNonceGapsForSender(addressText, 11)
	require.NoError(t, err)
	require.Empty(t, gaps.Gaps)
	last, err = proc.GetLastPoolNonceForSender("ordinary address label")
	require.Error(t, err)
	require.Zero(t, last)
	gaps, err = proc.GetTransactionsPoolNonceGapsForSender("ordinary address label", 11)
	require.Error(t, err)
	require.Nil(t, gaps)

	hash := func(value interface{}) []byte {
		t.Helper()
		raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(value)
		require.NoError(t, err)
		return blake2b.NewBlake2b().Compute(string(raw))
	}
	base := &block.Header{ShardID: shard, Nonce: 20, Round: 21, RootHash: root}
	baseHash := hash(base)
	require.NoError(t, chain.SetCurrentBlockHeaderAndRootHash(base, root))
	chain.SetCurrentBlockHeaderHash(baseHash)
	require.NoError(t, cache.OnExecutedBlock(base, root))

	tx := &transaction.Transaction{Nonce: 11, SndAddr: addr, RcvAddr: recipient, GasPrice: 1_000_000_000,
		GasLimit: 50_000, Value: big.NewInt(7)}
	rawHash := hash(tx)
	ok, added := cache.AddTx(&txcache.WrappedTransaction{Tx: tx, TxHash: rawHash, Size: 128})
	require.True(t, ok)
	require.True(t, added)
	last, err = proc.GetLastPoolNonceForSender(addressText)
	require.NoError(t, err)
	require.Equal(t, uint64(11), last)
	proposed := &block.Header{ShardID: shard, Nonce: 21, Round: 22, PrevHash: baseHash, RootHash: root}
	body := &block.Body{MiniBlocks: []*block.MiniBlock{{Type: block.TxBlock, SenderShardID: shard, ReceiverShardID: shard,
		TxHashes: [][]byte{rawHash}}}}
	require.NoError(t, cache.OnProposedBlock(hash(proposed), body, proposed, provider, baseHash))
	observed, err = proc.GetVirtualNonce(addressText)
	require.NoError(t, err)
	require.Equal(t, uint64(12), observed.VirtualNonce)
	require.Equal(t, base.GetNonce(), observed.LatestCommittedBlock.Nonce)
	require.Equal(t, hex.EncodeToString(baseHash), observed.LatestCommittedBlock.Hash)
	require.Equal(t, hex.EncodeToString(root), observed.LatestCommittedBlock.RootHash)
	// Read-side proposal observation does not change the ordinary account.
	account, err = accounts.GetExistingAccount(addr)
	require.NoError(t, err)
	require.Equal(t, uint64(11), account.GetNonce())
	currentRoot, err := accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, currentRoot)
}
