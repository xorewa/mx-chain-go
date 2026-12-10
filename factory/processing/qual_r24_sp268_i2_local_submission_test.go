package processing

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/api/groups"
	apiMock "github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever/shardedData"
	"github.com/multiversx/mx-chain-go/node/external"
	"github.com/multiversx/mx-chain-go/p2p"
	"github.com/multiversx/mx-chain-go/process/dataValidators"
	interceptorDisabled "github.com/multiversx/mx-chain-go/process/interceptors/disabled"
	"github.com/multiversx/mx-chain-go/process/interceptors/processor"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// A local native submission receipt: the real route handlers and the real
// intercepted-transaction signature/integrity, account validation and pool
// insertion, using a test-only facade transport wired directly to the local
// interceptor. No P2P transport, execution, admission or public network.
func TestQualR24SP268I2LocalReadOnlySubmission(t *testing.T) {
	token := qualSP268MetaToken(true, "F")
	keyGen := signing.NewKeyGenerator(ed25519.NewEd25519())
	signer := &singlesig.Ed25519Signer{}
	private, public := keyGen.GeneratePair()
	sender, err := public.ToByteArray()
	require.NoError(t, err)
	converter := testscommon.NewPubkeyConverterMock(32)
	codec := &marshal.GogoProtoMarshalizer{}
	signCodec := &marshal.JsonMarshalizer{}
	hasher := blake2b.NewBlake2b()
	shards, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	coordinator, err := sharding.NewMultiShardCoordinator(3, shards.ComputeId(sender))
	require.NoError(t, err)
	chain := []byte("synthetic-local-query")
	newTx := func(nonce uint64) *transaction.Transaction {
		t.Helper()
		tx := &transaction.Transaction{Nonce: nonce, SndAddr: sender, RcvAddr: core.ESDTSCAddress, Value: big.NewInt(0),
			Data: []byte("getTokenProperties@" + hex.EncodeToString([]byte(token))), GasPrice: 1, GasLimit: 60000000, ChainID: chain, Version: 1}
		msg, err := tx.GetDataForSigning(converter, signCodec, hasher)
		require.NoError(t, err)
		tx.Signature, err = signer.Sign(private, msg)
		require.NoError(t, err)
		return tx
	}
	transactions := []*transaction.Transaction{newTx(0), newTx(1), newTx(2)}
	txHash := func(tx *transaction.Transaction) []byte {
		raw, err := codec.Marshal(tx)
		require.NoError(t, err)
		return hasher.Compute(string(raw))
	}
	frontend := func(tx *transaction.Transaction) transaction.FrontendTransaction {
		return transaction.FrontendTransaction{Nonce: tx.Nonce, Sender: hex.EncodeToString(tx.SndAddr), Receiver: hex.EncodeToString(tx.RcvAddr),
			Value: tx.Value.String(), GasPrice: tx.GasPrice, GasLimit: tx.GasLimit, Data: tx.Data, Signature: hex.EncodeToString(tx.Signature),
			ChainID: string(tx.ChainID), Version: tx.Version}
	}
	single, err := json.Marshal(frontend(transactions[0]))
	require.NoError(t, err)
	bulk, err := json.Marshal([]transaction.FrontendTransaction{frontend(transactions[1]), frontend(transactions[2])})
	require.NoError(t, err)
	var responses [2][][]byte
	for i, enabled := range []bool{false, true} {
		world := qualLanetP43MetaNodeOver(t, enabled, qualSP268MetaStore(t))
		acc, err := world.user.LoadAccount(sender)
		require.NoError(t, err)
		require.NoError(t, acc.(state.UserAccountHandler).AddToBalance(big.NewInt(1000000000)))
		require.NoError(t, world.user.SaveAccount(acc))
		root, err := world.user.Commit()
		require.NoError(t, err)
		record := qualSP268MetaRecord(t, world, token)
		require.NotEmpty(t, record)
		if enabled {
			require.NoError(t, world.owner.BeginExecution())
		}
		white, err := interceptorDisabled.NewDisabledWhiteListDataVerifier()
		require.NoError(t, err)
		version := versioning.NewTxVersionChecker(1)
		flags := qualLanetP43Flags()
		fees := qualLanetP43Fees()
		validator, err := dataValidators.NewTxValidator(world.user, coordinator, white, converter, version, flags, 4)
		require.NoError(t, err)
		pool, err := shardedData.NewShardedData("r24-local-queries", storageunit.CacheConfig{Capacity: 100, SizeInBytes: 1 << 20, Shards: 1})
		require.NoError(t, err)
		direct, err := storageunit.NewCache(storageunit.CacheConfig{Type: "LRU", Capacity: 100})
		require.NoError(t, err)
		interceptor, err := processor.NewTxInterceptorProcessor(&processor.ArgTxInterceptorProcessor{ShardedDataCache: pool, TxValidator: validator, DirectSentTransactionsCache: direct})
		require.NoError(t, err)
		intercept := func(tx *transaction.Transaction) *nativeTx.InterceptedTransaction {
			raw, err := codec.Marshal(tx)
			require.NoError(t, err)
			out, err := nativeTx.NewInterceptedTransaction(raw, codec, signCodec, hasher, keyGen, signer, converter, coordinator,
				fees, white, smartContract.NewArgumentParser(), chain, true, hasher, version, flags)
			require.NoError(t, err)
			require.NoError(t, out.CheckValidity())
			require.NoError(t, interceptor.Validate(out, core.PeerID("local-test")))
			return out
		}
		facade := &apiMock.FacadeStub{
			CreateTransactionHandler: func(a *external.ArgsCreateTransaction) (*transaction.Transaction, []byte, error) {
				require.Less(t, a.Nonce, uint64(len(transactions)))
				template := transactions[a.Nonce]
				dto := frontend(template)
				require.Equal(t, dto.Sender, a.Sender)
				require.Equal(t, dto.Receiver, a.Receiver)
				require.Equal(t, dto.Signature, a.SignatureHex)
				require.Equal(t, dto.Data, a.DataField)
				require.Equal(t, dto.Value, a.Value)
				require.Equal(t, dto.GasLimit, a.GasLimit)
				require.Equal(t, dto.GasPrice, a.GasPrice)
				require.Equal(t, dto.Version, a.Version)
				require.Equal(t, dto.ChainID, a.ChainID)
				return template, txHash(template), nil
			},
			ValidateTransactionHandler: func(tx *transaction.Transaction) error {
				intercept(tx)
				return nil
			},
			SendBulkTransactionsHandler: func(txs []*transaction.Transaction) (uint64, error) {
				for _, tx := range txs {
					in := intercept(tx)
					saved, err := interceptor.Save(in, core.PeerID("local-test"), "local-test", p2p.Broadcast)
					require.NoError(t, err)
					require.True(t, saved)
					value, ok := pool.SearchFirstData(txHash(tx))
					require.True(t, ok)
					require.Equal(t, tx, value)
				}
				return uint64(len(txs)), nil
			},
		}
		group, err := groups.NewTransactionGroup(facade)
		require.NoError(t, err)
		router := gin.New()
		group.RegisterRoutes(router.Group("/transaction"), config.ApiRoutesConfig{APIPackages: map[string]config.APIPackageConfig{"transaction": {Routes: []config.RouteConfig{{Name: "/send", Open: true}, {Name: "/send-multiple", Open: true}}}}})
		for _, tc := range []struct {
			path string
			body []byte
		}{{"/send", single}, {"/send-multiple", bulk}} {
			req := httptest.NewRequest(http.MethodPost, "/transaction"+tc.path, bytes.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			res := httptest.NewRecorder()
			router.ServeHTTP(res, req)
			require.Equal(t, http.StatusOK, res.Code, res.Body.String())
			responses[i] = append(responses[i], res.Body.Bytes())
		}
		for _, tx := range transactions {
			value, ok := pool.SearchFirstData(txHash(tx))
			require.True(t, ok)
			require.Equal(t, tx, value)
		}
		require.Contains(t, string(responses[i][0]), hex.EncodeToString(txHash(transactions[0])))
		require.Contains(t, string(responses[i][1]), hex.EncodeToString(txHash(transactions[1])))
		require.Contains(t, string(responses[i][1]), hex.EncodeToString(txHash(transactions[2])))
		require.Equal(t, record, qualSP268MetaRecord(t, world, token))
		after, err := world.user.Commit()
		require.NoError(t, err)
		require.Equal(t, root, after)
	}
	require.Len(t, responses[0], 2)
	for i := range responses[0] {
		require.JSONEq(t, string(responses[0][i]), string(responses[1][i]))
	}
}
