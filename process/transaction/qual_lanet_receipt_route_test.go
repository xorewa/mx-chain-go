package transaction_test

import (
	"bytes"
	"encoding/json"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/block"
	dataTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"
	hashFactory "github.com/multiversx/mx-chain-core-go/hashing/factory"
	marshalFactory "github.com/multiversx/mx-chain-core-go/marshal/factory"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/chainparametersnotifier"
	"github.com/multiversx/mx-chain-go/common/enablers"
	converterFactory "github.com/multiversx/mx-chain-go/common/factory"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/txpool"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/p2p"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/economics"
	processFactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/interceptors"
	interceptorFactory "github.com/multiversx/mx-chain-go/process/interceptors/factory"
	"github.com/multiversx/mx-chain-go/process/interceptors/processor"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	cacheFixture "github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/testscommon/txcachemocks/mempool"
	"github.com/stretchr/testify/require"
)

// Lane T measurement (DEFECTS 24a route ii). Real configuration, real Ed25519
// signatures, the node's own intercepted-data verifier (built by its factory
// from config.toml [InterceptedDataVerifier]), the node's own verified-
// transactions whitelist (config.toml [WhiteListerVerifiedTxs]), the real
// TxInterceptorProcessor.Save and the real sharded pool with the native
// validation source configured, on a METACHAIN coordinator. The only stand-in
// is the request whitelist decision of txValidator.CheckTxWhiteList, which is
// reproduced exactly: a cross-shard transaction to this shard is admitted to
// the pool only when this node requested it (txValidator.go L240-257).
// The test records what the pool holds; it asserts the measured behaviour.

type lanetReceiptRouteFixture struct {
	t          *testing.T
	cfg        *config.Config
	source     transaction.NativeValidationSource
	whiteList  process.WhiteListHandler
	raw, hash  []byte
	tx         *dataTransaction.Transaction
	route      string
	topic      string
	signerChks *qualNativeReceiptCountingSigner
}

func lanetReceiptRouteNew(t *testing.T) *lanetReceiptRouteFixture {
	t.Helper()
	dir := filepath.Join("..", "..", "cmd", "node", "config")
	cfg, err := common.LoadMainConfig(filepath.Join(dir, "config.toml"))
	require.NoError(t, err)
	epochCfg, err := common.LoadEpochConfig(filepath.Join(dir, "enableEpochs.toml"))
	require.NoError(t, err)
	economicsCfg, err := common.LoadEconomicsConfig(filepath.Join(dir, "economics.toml"))
	require.NoError(t, err)
	converter, err := converterFactory.NewPubkeyConverter(cfg.AddressPubkeyConverter)
	require.NoError(t, err)
	proto, err := marshalFactory.NewMarshalizer(cfg.Marshalizer.Type)
	require.NoError(t, err)
	signMarshal, err := marshalFactory.NewMarshalizer(cfg.TxSignMarshalizer.Type)
	require.NoError(t, err)
	hasher, err := hashFactory.NewHasher(cfg.Hasher.Type)
	require.NoError(t, err)
	signHasher, err := hashFactory.NewHasher(cfg.TxSignHasher.Type)
	require.NoError(t, err)
	meta, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	epochNotifier := forking.NewGenericEpochNotifier()
	epochs, err := enablers.NewEnableEpochsHandler(epochCfg.EnableEpochs, epochNotifier)
	require.NoError(t, err)
	chainParameters, err := sharding.NewChainParametersHolder(sharding.ArgsChainParametersHolder{
		ChainParameters:         cfg.GeneralSettings.ChainParametersByEpoch,
		EpochStartEventNotifier: notifier.NewEpochStartSubscriptionHandler(),
		ChainParametersNotifier: chainparametersnotifier.NewChainParametersNotifier(),
	})
	require.NoError(t, err)
	version := versioning.NewTxVersionChecker(cfg.GeneralSettings.MinTransactionVersion)
	fees, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
		TxVersionChecker: version, Economics: economicsCfg, ChainParamsHandler: chainParameters,
		EpochNotifier: epochNotifier, EnableEpochsHandler: epochs,
		PubkeyConverter: converter, ShardCoordinator: meta,
	})
	require.NoError(t, err)
	epochNotifier.CheckEpoch(&block.Header{Epoch: 10})

	keyGen := signing.NewKeyGenerator(ed25519.NewEd25519())
	signer := &qualNativeReceiptCountingSigner{SingleSigner: &singlesig.Ed25519Signer{}}
	var key crypto.PrivateKey
	var sender []byte
	for i := 0; i < 256; i++ {
		k, pub := keyGen.GeneratePair()
		addr, e := pub.ToByteArray()
		require.NoError(t, e)
		if meta.ComputeId(addr) == 0 {
			key, sender = k, addr
			break
		}
	}
	require.NotNil(t, key, "a shard-0 sender")

	cache, err := storageunit.NewCache(storageFactory.GetCacherFromConfig(cfg.WhiteListerVerifiedTxs))
	require.NoError(t, err)
	t.Cleanup(func() { cache.Clear(); require.NoError(t, cache.Close()) })
	whiteList, err := interceptors.NewWhiteListDataVerifier(cache, 0)
	require.NoError(t, err)
	argsParser := smartContract.NewArgumentParser()

	tx := &dataTransaction.Transaction{Value: big.NewInt(0), SndAddr: sender, RcvAddr: bytes.Clone(core.ESDTSCAddress),
		GasPrice: fees.MinGasPrice(), Data: []byte("DRWARegisterToken@00@00@00"),
		ChainID: []byte(cfg.GeneralSettings.ChainID), Version: core.InitialVersionOfTransaction}
	tx.GasLimit = fees.ComputeGasLimit(tx)
	message, err := tx.GetDataForSigning(converter, signMarshal, signHasher)
	require.NoError(t, err)
	tx.Signature, err = signer.Sign(key, message)
	require.NoError(t, err)
	raw, err := proto.Marshal(tx)
	require.NoError(t, err)
	require.True(t, transaction.RequiresDRWANativeValidationReceipt(tx), "a lease-bound original to the metachain")

	source := transaction.NativeValidationSource{ProtoMarshalizer: proto, SignMarshalizer: signMarshal,
		Hasher: hasher, TxSignHasher: signHasher, KeyGen: keyGen, Signer: signer, Converter: converter, VersionChecker: version,
		ChainID: cfg.GeneralSettings.ChainID, Coordinator: meta, FeeHandler: fees, VerifiedTransactions: whiteList,
		ArgsParser: argsParser, EnableEpochsHandler: epochs, EnableSignedTxWithHash: epochs.IsFlagEnabled(common.TransactionSignedWithTxHashFlag)}
	return &lanetReceiptRouteFixture{t: t, cfg: cfg, source: source, whiteList: whiteList, raw: raw, hash: hasher.Compute(string(raw)), tx: tx,
		route: process.ShardCacherIdentifier(0, core.MetachainShardId),
		topic: processFactory.TransactionTopic + meta.CommunicationIdentifier(0), signerChks: signer}
}

// intercepted is a NEW object from the received bytes, as the tx data factory
// creates one per received message (interceptedTxDataFactory.Create).
func (f *lanetReceiptRouteFixture) intercepted() *transaction.InterceptedTransaction {
	f.t.Helper()
	s := f.source
	in, err := transaction.NewInterceptedTransaction(f.raw, s.ProtoMarshalizer, s.SignMarshalizer, s.Hasher, s.KeyGen, s.Signer, s.Converter,
		s.Coordinator, s.FeeHandler, s.VerifiedTransactions, s.ArgsParser, []byte(s.ChainID), s.EnableSignedTxWithHash, s.TxSignHasher, s.VersionChecker, s.EnableEpochsHandler)
	require.NoError(f.t, err)
	return in
}

func (f *lanetReceiptRouteFixture) verifier() process.InterceptedDataVerifier {
	f.t.Helper()
	v, err := interceptorFactory.NewInterceptedDataVerifierFactory(interceptorFactory.InterceptedDataVerifierFactoryArgs{
		InterceptedDataVerifierConfig: f.cfg.InterceptedDataVerifier,
	}).Create(f.topic)
	require.NoError(f.t, err)
	return v
}

type lanetReceiptPool interface {
	dataRetriever.ShardedDataCacherNotifier
	ConfigureNativeValidationSource(*transaction.NativeValidationSource) error
	NativeValidationReceiptFor([]byte, string, *dataTransaction.Transaction) *transaction.NativeValidationReceipt
}

// save runs the real TxInterceptorProcessor.Save on a real configured pool;
// requested reproduces CheckTxWhiteList for a cross-shard transaction to me.
func (f *lanetReceiptRouteFixture) save(pool lanetReceiptPool, in *transaction.InterceptedTransaction, requested bool, method p2p.BroadcastMethod) bool {
	f.t.Helper()
	save, err := processor.NewTxInterceptorProcessor(&processor.ArgTxInterceptorProcessor{
		ShardedDataCache: pool,
		TxValidator: &mock.TxValidatorStub{CheckTxWhiteListCalled: func(process.InterceptedData) error {
			if requested {
				return nil
			}
			return process.ErrTransactionIsNotWhitelisted
		}},
		DirectSentTransactionsCache: &cacheFixture.CacherStub{},
	})
	require.NoError(f.t, err)
	stored, err := save.Save(in, "", f.topic, method)
	require.NoError(f.t, err)
	return stored
}

func (f *lanetReceiptRouteFixture) pool() lanetReceiptPool {
	f.t.Helper()
	p, err := txpool.NewShardedTxPool(txpool.ArgShardedTxPool{
		Config:      storageunit.CacheConfig{Capacity: 100, SizePerSender: 10, SizeInBytes: 409600, SizeInBytesPerSender: 40960, Shards: 1},
		Marshalizer: f.source.ProtoMarshalizer, TxGasHandler: mempool.NewTxGasHandlerMock(), NumberOfShards: 3,
		TxCacheBoundsConfig: config.TxCacheBoundsConfig{MaxNumBytesPerSenderUpperBound: 33554432, MaxTrackedBlocks: 100},
	})
	require.NoError(f.t, err)
	require.NoError(f.t, p.ConfigureNativeValidationSource(&f.source))
	f.t.Cleanup(p.Clear)
	return p
}

type lanetReceiptStep struct {
	Step                  string `json:"step"`
	Method                string `json:"broadcast_method"`
	VerifyErr             string `json:"verify_error"`
	SignatureChecks       int64  `json:"signature_checks_in_step"`
	ReceiptOnObject       bool   `json:"receipt_on_intercepted_object"`
	StoredInPool          bool   `json:"stored_in_pool"`
	PoolReceiptForProcess bool   `json:"pool_receipt_for_processing"`
}

func (f *lanetReceiptRouteFixture) step(name string, v process.InterceptedDataVerifier, pool lanetReceiptPool, requested bool, method p2p.BroadcastMethod) lanetReceiptStep {
	f.t.Helper()
	before := f.signerChks.checks.Load()
	in := f.intercepted()
	verifyErr := v.Verify(in, f.topic, method)
	s := lanetReceiptStep{Step: name, Method: map[p2p.BroadcastMethod]string{p2p.Broadcast: "broadcast", p2p.Direct: "direct (request response)"}[method]}
	if verifyErr != nil {
		s.VerifyErr = verifyErr.Error()
	}
	s.SignatureChecks = f.signerChks.checks.Load() - before
	s.ReceiptOnObject = in.NativeValidationReceipt() != nil
	if verifyErr == nil {
		s.StoredInPool = f.save(pool, in, requested, method)
	}
	_, s.StoredInPool = pool.SearchFirstData(f.hash)
	if stored, ok := pool.SearchFirstData(f.hash); ok {
		s.PoolReceiptForProcess = pool.NativeValidationReceiptFor(f.hash, f.route, stored.(*dataTransaction.Transaction)) != nil
	}
	raw, err := json.Marshal(s)
	require.NoError(f.t, err)
	f.t.Logf("receipt-route %s", raw)
	return s
}

// The metachain validator's ordinary arrival order for a shard-0 original to
// the metachain: the user broadcast on transactions_0_META, then the response
// to its own request when the miniblock needs it.
func TestQualLanetReceiptRouteBroadcastThenRequested(t *testing.T) {
	f := lanetReceiptRouteNew(t)
	v := f.verifier()
	pool := f.pool()

	first := f.step("1 broadcast, not requested", v, pool, false, p2p.Broadcast)
	require.Empty(t, first.VerifyErr)
	require.Equal(t, int64(1), first.SignatureChecks, "the native signature check ran")
	require.True(t, first.ReceiptOnObject)
	require.False(t, first.StoredInPool, "a cross-shard transaction to me is not pooled unless requested")

	second := f.step("2 requested, response arrives direct within the verifier span", v, pool, true, p2p.Direct)
	require.Empty(t, second.VerifyErr)
	require.Zero(t, second.SignatureChecks, "the verifier cache answered; CheckValidity did not run on this object")
	require.False(t, second.ReceiptOnObject)
	require.True(t, second.StoredInPool)
	require.False(t, second.PoolReceiptForProcess, "the pooled transaction has no receipt")
}

// The same request response with the intercepted-data verifier's entry gone
// (span over, or a fresh verifier) but the verified-transactions whitelist
// still holding the hash: CheckValidity runs and skips the cryptographic path.
func TestQualLanetReceiptRouteVerifiedWhitelistHit(t *testing.T) {
	f := lanetReceiptRouteNew(t)
	pool := f.pool()
	f.step("1 broadcast, not requested", f.verifier(), pool, false, p2p.Broadcast)
	require.True(t, f.whiteList.IsWhiteListed(f.intercepted()))
	second := f.step("2 requested, fresh verifier, whitelist still holds the hash", f.verifier(), pool, true, p2p.Direct)
	require.Empty(t, second.VerifyErr)
	require.Zero(t, second.SignatureChecks)
	require.False(t, second.ReceiptOnObject)
	require.True(t, second.StoredInPool)
	require.False(t, second.PoolReceiptForProcess)
}

// Control: the node never saw the broadcast (or restarted, both caches empty):
// the requested response is fully validated and pooled with its receipt.
func TestQualLanetReceiptRouteRequestedOnly(t *testing.T) {
	f := lanetReceiptRouteNew(t)
	only := f.step("1 requested only", f.verifier(), f.pool(), true, p2p.Direct)
	require.Empty(t, only.VerifyErr)
	require.Equal(t, int64(1), only.SignatureChecks)
	require.True(t, only.ReceiptOnObject)
	require.True(t, only.StoredInPool)
	require.True(t, only.PoolReceiptForProcess)
}
