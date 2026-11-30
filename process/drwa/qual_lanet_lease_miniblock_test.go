package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/guardian"
	"github.com/multiversx/mx-chain-go/process/interceptors"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	commonMocks "github.com/multiversx/mx-chain-go/testscommon/common"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// The third level (DEFECTS 24a): one destination miniblock on the metachain,
// processed by upstream's transactions preprocessor (ProcessMiniBlock) over
// the metachain processor of a lease world, carrying in order an accepted
// lease-bound transaction, one refused as a user error, one that ends in
// vm.ErrDRWAExecution, and an ordinary transaction. The miniblock's
// transactions are four originals of ONE sender, signed and natively
// validated as the lease world signs its one original, over the SAME store.
//
// newClosingLeaseWorldWith signs one original with a key it keeps private to
// the function, and sp238WorldFrom seeds the registration state in a closure
// private to that function. Both constructions are copied here
// (lanetBlockWorldNew, lanetRegistrationSeed), unchanged apart from keeping
// the key and signing further originals with it.

type lanetBlockWorld struct {
	w    *closingLeaseWorld
	sign func(data []byte, value *big.Int, gas uint64, nonce uint64, relayed bool) (*nativeTx.Transaction, *nativeValidation.NativeValidationReceipt, []byte)
}

// lanetBlockWorldNew is newClosingLeaseWorldWith (scenario bind_control, with
// a prepare) keeping its signing key.
func lanetBlockWorldNew(t *testing.T, prepare func(sender []byte, accounts state.AccountsAdapter) (data []byte, value *big.Int, gas uint64)) *lanetBlockWorld {
	t.Helper()
	return lanetBlockWorldNewWith(t, prepare, nil)
}

// lanetBlockWorldNewWith is lanetBlockWorldNew whose hook, when enabledAt is
// set, carries the node's epoch-and-round header-time predicate.
func lanetBlockWorldNewWith(t *testing.T, prepare func(sender []byte, accounts state.AccountsAdapter) (data []byte, value *big.Int, gas uint64), enabledAt func(uint32, uint64) bool) *lanetBlockWorld {
	t.Helper()
	cfg, err := common.LoadMainConfig(filepath.Join("..", "..", "cmd", "node", "config", "config.toml"))
	require.NoError(t, err)
	ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body)
	flags := qualCandidateFlags(t, ec, ec.EnableEpochs.SupernovaEnableEpoch)
	key, pub := qualNativeAccountKeyGen.GeneratePair()
	sender, err := pub.ToByteArray()
	require.NoError(t, err)
	var preparedData []byte
	var preparedValue *big.Int
	var preparedGas uint64
	count := make([]byte, 8)
	token := []byte("AAA-abcdef")
	f := qualRegistryTransportWithSetup(t, false, count, []byte{1}, false, func(accounts state.AccountsAdapter) {
		a, e := accounts.LoadAccount(core.ESDTSCAddress)
		require.NoError(t, e)
		body, e := (&marshal.GogoProtoMarshalizer{}).Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: bytes.Clone(sender), TokenName: []byte("TokenName"), TickerName: []byte("AAA"), TokenType: []byte(core.FungibleESDT), CanChangeOwner: true})
		require.NoError(t, e)
		require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue(token, body))
		require.NoError(t, accounts.SaveAccount(a))
		preparedData, preparedValue, preparedGas = prepare(sender, accounts)
	})
	transport, err := newRegistryTransport(f.reader, 2, f.limit)
	require.NoError(t, err)
	projection, err := transport.reconstruct(f.anchor, f.count, f.members)
	require.NoError(t, err)
	store := &qualRegistrationCandidateStore{qualNativeStore: &qualNativeStore{AccountsAdapter: f.source}}
	coordinator, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	candidate, err := reconstructRegistrationCandidate(store, coordinator, 2, projection)
	require.NoError(t, err)
	notifier := forking.NewGenericEpochNotifier()
	guarded, err := guardian.NewGuardedAccount(&marshal.GogoProtoMarshalizer{}, notifier, qualNativeGuardianDelay)
	require.NoError(t, err)
	locker := &sync.RWMutex{}
	_, hook, pool := qualNativeCreateVMAndBlockchainHookAndDataPool(store, qualNativeCreateMockGasScheduleNotifier(), qualNativeCreateDefaultVMConfig(), coordinator, locker, notifier, flags, &testscommon.ChainHandlerStub{}, guarded, true)
	if enabledAt != nil {
		require.NoError(t, hook.Close())
		require.NoError(t, pool.Close())
		hook, pool = lanetHeaderOnlyHookAt(store, coordinator, notifier, flags, guarded, enabledAt)
	}
	t.Cleanup(func() { require.NoError(t, hook.Close()); require.NoError(t, pool.Close()) })
	header := &block.MetaBlockV3{Epoch: ec.EnableEpochs.SupernovaEnableEpoch, TimestampMs: 1000, ChainID: []byte(cfg.GeneralSettings.ChainID)}
	require.NoError(t, hook.SetEpochStartHeader(header))
	install, end, err := hook.BeginDRWAHeaderEvaluation()
	require.NoError(t, err)
	require.NoError(t, install(header))
	trace := []string{}
	var prepared *vmcommon.ContractCallInput
	var output *vmcommon.VMOutput
	var classifier vm.DRWATokenClassifier = candidate
	physical := qualSystemSCNativeObserved(t, store, classifier, hook, func(context vm.ContextHandler) vm.ContextHandler {
		return &qualNativePreludeObserver{ContextHandler: context, trace: &trace, input: &prepared, output: &output}
	})
	container := &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) { return physical.runtime, nil }}
	fees := postprocess.NewFeeAccumulator()
	execution, err := qualNativeCreateTxProcessorWithOneSCExecutorWithVMs(store, container, hook, fees, coordinator, ec.EnableEpochs, testscommon.GetDefaultRoundsConfig(), locker, pool, notifier, guarded, forking.NewGenericRoundNotifier(), &testscommon.ChainHandlerStub{}, 0.5, true)
	require.NoError(t, err)
	proto := &marshal.GogoProtoMarshalizer{}
	hasher := integrationtests.TestHasher
	cacher, err := storageunit.NewCache(storageFactory.GetCacherFromConfig(cfg.WhiteListerVerifiedTxs))
	require.NoError(t, err)
	t.Cleanup(func() { cacher.Clear(); require.NoError(t, cacher.Close()) })
	whitelist, err := interceptors.NewWhiteListDataVerifier(cacher, 0)
	require.NoError(t, err)
	parser := smartContract.NewArgumentParser()
	version := versioning.NewTxVersionChecker(core.InitialVersionOfTransaction)
	var relayerKey crypto.PrivateKey
	var relayer []byte
	sign := func(data []byte, value *big.Int, gas uint64, nonce uint64, relayed bool) (*nativeTx.Transaction, *nativeValidation.NativeValidationReceipt, []byte) {
		tx := &nativeTx.Transaction{Nonce: nonce, Value: new(big.Int).Set(value), SndAddr: sender, RcvAddr: bytes.Clone(core.ESDTSCAddress), GasPrice: execution.EconomicsHandler.MinGasPrice(),
			GasLimit: gas, Data: bytes.Clone(data), ChainID: []byte(cfg.GeneralSettings.ChainID), Version: core.InitialVersionOfTransaction}
		if relayed {
			for relayer == nil {
				candidateKey, candidatePub := qualNativeAccountKeyGen.GeneratePair()
				address, e := candidatePub.ToByteArray()
				require.NoError(t, e)
				if coordinator.SameShard(address, sender) {
					relayerKey, relayer = candidateKey, address
				}
			}
			tx.RelayerAddr = bytes.Clone(relayer)
		}
		require.NoError(t, execution.EconomicsHandler.CheckValidityTxValues(tx))
		message, e := tx.GetDataForSigning(qualNativeHexConverter, qualNativeTxSignMarshalizer, qualNativeTxSignHasher)
		require.NoError(t, e)
		tx.Signature, e = qualNativeSingleSigner.Sign(key, message)
		require.NoError(t, e)
		if relayed {
			tx.RelayerSignature, e = qualNativeSingleSigner.Sign(relayerKey, message)
			require.NoError(t, e)
		}
		encoded, e := proto.Marshal(tx)
		require.NoError(t, e)
		intercepted, e := nativeValidation.NewInterceptedTransaction(encoded, proto, qualNativeTxSignMarshalizer, hasher, qualNativeAccountKeyGen, qualNativeSingleSigner, qualNativeHexConverter, coordinator, execution.EconomicsHandler, whitelist, parser, tx.ChainID, flags.IsFlagEnabled(common.TransactionSignedWithTxHashFlag), qualNativeTxSignHasher, version, flags)
		require.NoError(t, e)
		require.NoError(t, intercepted.CheckValidity())
		return intercepted.Transaction().(*nativeTx.Transaction), intercepted.NativeValidationReceipt(), intercepted.Hash()
	}
	actual, receipt, hash := sign(preparedData, preparedValue, preparedGas, 0, false)
	require.NotNil(t, receipt)
	candidate.native = &registrationNativeExecution{source: nativeValidation.NativeValidationSource{ProtoMarshalizer: proto, SignMarshalizer: qualNativeTxSignMarshalizer, Hasher: hasher, TxSignHasher: qualNativeTxSignHasher, KeyGen: qualNativeAccountKeyGen, Signer: qualNativeSingleSigner, Converter: qualNativeHexConverter, VersionChecker: version, Coordinator: coordinator, FeeHandler: execution.EconomicsHandler, VerifiedTransactions: whitelist, ArgsParser: parser, EnableEpochsHandler: flags, EnableSignedTxWithHash: flags.IsFlagEnabled(common.TransactionSignedWithTxHashFlag), ChainID: string(actual.ChainID)}, headers: hook, physical: physical.runtime}
	var ended sync.Once
	once := func() { ended.Do(end) }
	t.Cleanup(once)
	w := &closingLeaseWorld{candidate: candidate, store: store, tx: actual, receipt: receipt, runtime: physical.runtime,
		hash: hash, parser: parser, end: once, header: header, hook: hook, builtIns: hook.GetBuiltinFunctionsContainer()}
	return &lanetBlockWorld{w: w, sign: sign}
}

// lanetRegistrationSeed is the seeding closure of sp238WorldFrom for a
// registration (r.call nil, no intent call), unchanged.
func lanetRegistrationSeed(t *testing.T, r *sp238Registration, sender []byte, accounts state.AccountsAdapter) ([]byte, *big.Int, uint64) {
	_, ctx, keys := qualR3Fixture(t, 5000)
	r.ctx, r.keys = ctx, keys
	ctx.network, ctx.issuer, ctx.manager = []byte(sp238Domain), sender, ReservedManagerAddress()
	scope := qualRecordFrame(ctx.network, ctx.scopeOwner, ctx.programme)
	ctx.admission.scope, ctx.pa.scope, ctx.independent.scope = scope, scope, scope
	profile := qualA38Split(qualA38Bytes(t, "profile"))
	profile[1], profile[2] = ctx.network, ctx.manager
	ctx.profile = qualRecordFrame(profile...)
	creation := qualA38Split(qualA38Bytes(t, "creation"))
	creation[2] = qualA38Hash(ctx.profile)
	r.creation = qualRecordFrame(creation...)
	admissionVersion := qualScopedHash("VERSION", scope, nil, ctx.admission.body)
	independentVersion := qualScopedHash("VERSION", scope, nil, ctx.independent.body)
	decision := qualRecordFrame(scope, sender, []byte("decision-1"), []byte("off-chain-evidence-commitment"), admissionVersion, qualA38U64(5000))
	intent := qualA38Split(ctx.intentBody)
	intent[0], intent[1], intent[5], intent[10] = ctx.network, sender, creation[2], decision
	intent[8] = qualA38Hash(qualRecordFrame([]byte("DRWA/CREATION_PROPERTIES/v1"), creation[2], creation[5]))
	ctx.intentBody = qualRecordFrame(intent...)
	ctx.intentHash = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), ctx.intentBody))
	ctx.intentID = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), ctx.network, ctx.issuer, ctx.programme, intent[3], ctx.intentHash))

	key := func(kind string, id []byte) []byte { return append([]byte(scopedAdmissionPrefix+kind+"@"), id...) }
	sp238Put(t, accounts, []byte(reservedManagerKey), ReservedManagerAddress())
	budget := make([]byte, 32)
	// Fixture completion (owner decisions 115, 128 item 1), as in the world
	// this seed copies (sp238WorldFrom): the planted budget counts the
	// genesis exempt record planted below and what the admission of
	// decision-1 retained (its record, the standing record, its withdrawal
	// record's reserved room) - 5 records - admitted in an epoch before the
	// block. Before: 1 record, the budget record's own bytes.
	decisionKey := key("decision", qualScopedHash("DECISION", scope, sender, []byte("decision-1")))
	standingKey := key("standing", qualScopedHash("STANDING", scope, sender))
	tombstoneKey := key("withdrawn", qualScopedHash("DECISION", scope, sender, []byte("decision-1")))
	binary.BigEndian.PutUint64(budget, 5)
	binary.BigEndian.PutUint64(budget[8:], uint64(len(scopedAdmissionPrefix+"budget")+32+len(scopedAdmissionPrefix+"exempt")+16+
		len(decisionKey)+len(decision)+len(standingKey)+8+len(tombstoneKey)+len(decision)))
	sp238Put(t, accounts, []byte(scopedAdmissionPrefix+"budget"), budget)
	// The second budget record (withdrawal count) that genesis writes beside
	// the budget record at count zero: epoch (8) and count (8). Owner entries
	// 114 item 7 and 117; fixture completion requested by Lane E for its
	// correction of defects 41 and 46. Unread before that correction.
	sp238Put(t, accounts, []byte(scopedAdmissionPrefix+"exempt"), make([]byte, 16))
	sp238Put(t, accounts, key("current", qualScopedHash("SCOPE", scope, []byte("REGISTER_TOKEN_ADMISSION"))), qualRecordFrame(scope, admissionVersion))
	sp238Put(t, accounts, key("version", admissionVersion), qualRecordFrame(scope, nil, ctx.admission.body))
	sp238Put(t, accounts, key("current", qualScopedHash("SCOPE", scope, []byte("REGISTER_TOKEN"))), qualRecordFrame(scope, independentVersion))
	sp238Put(t, accounts, key("version", independentVersion), qualRecordFrame(scope, nil, ctx.independent.body))
	sp238Put(t, accounts, key("decision", qualScopedHash("DECISION", scope, sender, []byte("decision-1"))), decision)
	// The issuer's standing record, in force (eight zero bytes), without which
	// a planted decision is out of force once defect 41 is corrected (owner
	// entries 115, 119). Fixture completion requested by Lane E. Unread before
	// that correction.
	sp238Put(t, accounts, key("standing", qualScopedHash("STANDING", scope, sender)), make([]byte, 8))
	sp238Put(t, accounts, append([]byte(registrationIntentPrefix), ctx.intentID...), qualRecordFrame(ctx.intentBody, []byte("OPEN"), nil))
	r.certificates.admission = r.sign(qualR3Message(r.ctx, "REGISTER_TOKEN_ADMISSION", 950, 1040), "REGISTER_TOKEN_ADMISSION")
	r.certificates.possession = r.sign(qualR3Message(r.ctx, "PROGRAM_ADMINISTRATION", 950, 1040), "PROGRAM_ADMINISTRATION")
	r.certificates.independent = r.sign(qualA38Message(t, r.ctx, 950, 1040), "REGISTER_TOKEN")
	return lanetRegistrationData(r, nil), r.value, 60000000
}

// lanetRegistrationData is the registration call of the world's intent with
// the given certificate frame (nil: the three certificates).
func lanetRegistrationData(r *sp238Registration, frame []byte) []byte {
	if frame == nil {
		frame = qualRecordFrame(r.certificates.admission, r.certificates.possession, r.certificates.independent)
	}
	return []byte(fmt.Sprintf("DRWARegisterToken@%s@%s@%s", hex.EncodeToString(r.ctx.intentID), hex.EncodeToString(r.creation), hex.EncodeToString(frame)))
}

// lanetPool is the metachain's transaction pool for the miniblock's route:
// the four originals, and the native validation receipt of each, keyed by its
// hash, as the pool transport hands it to ProcessMiniBlock.
type lanetPool struct {
	*testscommon.ShardedDataStub
	route    string
	cache    storage.Cacher
	receipts map[string]*nativeValidation.NativeValidationReceipt
}

func (p *lanetPool) NativeValidationReceiptEnabled() bool { return true }
func (p *lanetPool) NativeValidationReceiptFor(hash []byte, route string, _ *nativeTx.Transaction) *nativeValidation.NativeValidationReceipt {
	if route != p.route {
		return nil
	}
	return p.receipts[string(hash)]
}

var _ dataRetriever.ShardedDataCacherNotifier = (*lanetPool)(nil)

// lanetBlockEntry is one transaction of the miniblock.
type lanetBlockEntry struct {
	label   string
	tx      *nativeTx.Transaction
	receipt *nativeValidation.NativeValidationReceipt
	hash    []byte
}

type lanetBlock struct {
	bw         *lanetBlockWorld
	r          *sp238Registration
	entries    []lanetBlockEntry
	preprocess interface {
		ProcessMiniBlock(*block.MiniBlock, func() bool, func() bool, bool, bool, int, process.PreProcessorExecutionInfoHandler, process.GasProcessingPolicy) ([][]byte, int, bool, error)
	}
	mb           *block.MiniBlock
	sourceShard  uint32
	metaNotifier func()
	results      func() []data.TransactionHandler
	// pool is the validator's transaction pool, kept so a test can change
	// which receipts this validator holds.
	pool *lanetPool
}

// lanetBlockNew builds the world, the four originals and the preprocessor.
// third is the third original: "relayed" (a relayed registration, refused
// before the lease) or "none" (the control miniblock without it).
func lanetBlockNew(t *testing.T, third string) *lanetBlock {
	t.Helper()
	return lanetBlockBuild(t, func(b *lanetBlock) {
		r, bw, w := b.r, b.bw, b.bw.w
		b.entries = append(b.entries, lanetBlockEntry{"1 accepted registration", w.tx, w.receipt, w.hash})
		twoCertificates := qualRecordFrame(r.certificates.admission, r.certificates.possession)
		tx, receipt, hash := bw.sign(lanetRegistrationData(r, twoCertificates), big.NewInt(1000), 60000000, 1, false)
		b.entries = append(b.entries, lanetBlockEntry{"2 registration refused (a frame of two certificates)", tx, receipt, hash})
		if third == "relayed" {
			tx, receipt, hash = bw.sign(lanetRegistrationData(r, nil), big.NewInt(1000), 60000000, 2, true)
			b.entries = append(b.entries, lanetBlockEntry{"3 relayed registration", tx, receipt, hash})
		}
	})
}

// lanetBlockBuild builds the world and the registration, lets originals add
// the miniblock's lease-bound originals, appends the ordinary transaction
// and builds the preprocessor.
func lanetBlockBuild(t *testing.T, originals func(b *lanetBlock)) *lanetBlock {
	t.Helper()
	return lanetBlockBuildWith(t, originals, nil)
}

// lanetBlockBuildWith is lanetBlockBuild over lanetBlockWorldNewWith.
func lanetBlockBuildWith(t *testing.T, originals func(b *lanetBlock), enabledAt func(uint32, uint64) bool) *lanetBlock {
	t.Helper()
	return lanetBlockBuildSeeded(t, originals, enabledAt, nil)
}

// lanetBlockBuildSeeded is lanetBlockBuildWith whose seeded state and
// registration a test may change before the world's transaction is signed
// (change, with the registration's data built again after it), and whose
// installed ingress it may complete before the block is built (after: for
// example with a convergence host).
func lanetBlockBuildSeeded(t *testing.T, originals func(b *lanetBlock), enabledAt func(uint32, uint64) bool,
	change func(r *sp238Registration, accounts state.AccountsAdapter), after ...func(r *sp238Registration)) *lanetBlock {
	t.Helper()
	r := &sp238Registration{t: t, supported: true, domain: sp238Domain, value: big.NewInt(1000), certificates: &sp238Certificates{}, intentGas: 5000000}
	bw := lanetBlockWorldNewWith(t, func(sender []byte, accounts state.AccountsAdapter) ([]byte, *big.Int, uint64) {
		data, value, gas := lanetRegistrationSeed(t, r, sender, accounts)
		if change != nil {
			change(r, accounts)
			data = lanetRegistrationData(r, nil)
		}
		return data, value, gas
	}, enabledAt)
	r.w = bw.w
	r.install()
	for _, complete := range after {
		complete(r)
	}
	b := &lanetBlock{bw: bw, r: r}
	w := bw.w
	originals(b)
	ordinary := []byte(fmt.Sprintf("transferOwnership@%x@%x", []byte("AAA-abcdef"), bytes.Repeat([]byte{2}, 32)))
	tx, receipt, hash := bw.sign(ordinary, big.NewInt(0), 1000000, uint64(len(b.entries)), false)
	require.False(t, nativeValidation.RequiresDRWANativeValidationReceipt(tx), "the last transaction is ordinary")
	b.entries = append(b.entries, lanetBlockEntry{fmt.Sprintf("%d ordinary transferOwnership", len(b.entries)+1), tx, receipt, hash})

	meta := lanetMetaOf(t, w)
	b.sourceShard = func() uint32 {
		c, err := sharding.NewMultiShardCoordinator(3, 0)
		require.NoError(t, err)
		return c.ComputeId(w.tx.SndAddr)
	}()
	coordinatorMeta, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	route := process.ShardCacherIdentifier(b.sourceShard, core.MetachainShardId)
	pool := &lanetPool{ShardedDataStub: &testscommon.ShardedDataStub{}, route: route, cache: cache.NewCacherMock(), receipts: map[string]*nativeValidation.NativeValidationReceipt{}}
	pool.ShardDataStoreCalled = func(id string) storage.Cacher {
		if id == route {
			return pool.cache
		}
		return nil
	}
	b.mb = &block.MiniBlock{Type: block.TxBlock, SenderShardID: b.sourceShard, ReceiverShardID: core.MetachainShardId}
	for _, e := range b.entries {
		pool.cache.Put(e.hash, e.tx, 0)
		if e.receipt != nil {
			pool.receipts[string(e.hash)] = e.receipt
		}
		b.mb.TxHashes = append(b.mb.TxHashes, e.hash)
	}
	ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body).EnableEpochs
	notifier := forking.NewGenericEpochNotifier()
	flags, err := enablers.NewEnableEpochsHandler(ec, notifier)
	require.NoError(t, err)
	notifier.CheckEpoch(w.header)
	rounds, err := enablers.NewEnableRoundsHandler(testscommon.GetDefaultRoundsConfig(), forking.NewGenericRoundNotifier())
	require.NoError(t, err)
	p, err := preprocess.NewTransactionPreprocessor(preprocess.ArgsTransactionPreProcessor{
		BasePreProcessorArgs: preprocess.BasePreProcessorArgs{
			DataPool: pool, Store: &storageStubs.ChainStorerStub{}, Hasher: integrationtests.TestHasher, Marshalizer: integrationtests.TestMarshalizer,
			ShardCoordinator: coordinatorMeta, Accounts: w.store, AccountsProposal: w.store, OnRequestTransaction: func(uint32, [][]byte) {},
			GasHandler: &mock.GasHandlerMock{}, PubkeyConverter: qualNativeHexConverter, BlockSizeComputation: &testscommon.BlockSizeComputationStub{},
			BalanceComputation: &testscommon.BalanceComputationStub{}, ProcessedMiniBlocksTracker: &testscommon.ProcessedMiniBlocksTrackerStub{},
			TxExecutionOrderHandler: &commonMocks.TxExecutionOrderHandlerStub{}, EconomicsFee: meta.econ, EnableEpochsHandler: flags,
			EpochNotifier: notifier, EnableRoundsHandler: rounds, RoundNotifier: forking.NewGenericRoundNotifier(),
		},
		TxProcessor:                  meta.processor,
		BlockTracker:                 &mock.BlockTrackerMock{},
		BlockType:                    block.TxBlock,
		TxTypeHandler:                meta.txType,
		ScheduledTxsExecutionHandler: &testscommon.ScheduledTxsExecutionStub{},
		TxCacheSelectionConfig: config.TxCacheSelectionConfig{SelectionGasBandwidthIncreasePercent: 400, SelectionGasBandwidthIncreaseScheduledPercent: 260,
			SelectionGasRequested: 10_000_000_000, SelectionMaxNumTxs: 30000, SelectionLoopDurationCheckInterval: 10},
		TxVersionCheckerHandler: versioning.NewTxVersionChecker(qualNativeMinTransactionVersion),
	})
	require.NoError(t, err)
	b.preprocess = p
	b.metaNotifier = meta.checkEpoch
	b.results = meta.results
	b.pool = pool
	return b
}

// lanetBlockResult is what ProcessMiniBlock did.
type lanetBlockResult struct {
	Attempt       int      `json:"attempt"`
	Err           string   `json:"error"`
	IsDRWA        bool     `json:"error_is_drwa_execution"`
	Index         int      `json:"index_of_last_tx_processed"`
	Bool          bool     `json:"bool"`
	ProcessedTxs  int      `json:"processed_hashes_returned"`
	IntentStatus  string   `json:"intent_status_after"`
	RegistryCount uint64   `json:"registry_count_after"`
	AAAOwner      string   `json:"aaa_owner_after"`
	HandedResults int      `json:"results_handed_on"`
	Labels        []string `json:"miniblock"`
}

func (b *lanetBlock) run(t *testing.T, attempt int) *lanetBlockResult {
	t.Helper()
	b.metaNotifier()
	hashes, index, flag, err := b.preprocess.ProcessMiniBlock(b.mb, func() bool { return true }, func() bool { return true }, false, false, -1,
		&testscommon.PreProcessorExecutionInfoHandlerMock{}, process.GasProcessingPolicy{})
	res := &lanetBlockResult{Attempt: attempt, Err: lanetErr(err), IsDRWA: err != nil && errors.Is(err, vm.ErrDRWAExecution), Index: index, Bool: flag, ProcessedTxs: len(hashes)}
	res.IntentStatus = b.r.status()
	res.RegistryCount = b.r.count()
	account, loadErr := b.bw.w.store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, loadErr)
	raw, _, getErr := account.(state.UserAccountHandler).RetrieveValue([]byte("AAA-abcdef"))
	require.NoError(t, getErr)
	native := &systemSmartContracts.ESDTDataV2{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(native, raw))
	switch {
	case bytes.Equal(native.OwnerAddress, b.bw.w.tx.SndAddr):
		res.AAAOwner = "sender (unchanged)"
	case bytes.Equal(native.OwnerAddress, bytes.Repeat([]byte{2}, 32)):
		res.AAAOwner = "successor (transferOwnership executed)"
	default:
		res.AAAOwner = hex.EncodeToString(native.OwnerAddress)
	}
	res.HandedResults = len(b.results())
	for _, e := range b.entries {
		res.Labels = append(res.Labels, e.label)
	}
	return res
}

func lanetBlockLog(t *testing.T, label string, r *lanetBlockResult) {
	t.Helper()
	raw, err := json.Marshal(r)
	require.NoError(t, err)
	t.Logf("LANETBLOCK %s %s", label, raw)
}

// The miniblock: an accepted registration, a refused one (user error), a
// relayed registration (refused before the lease), an ordinary
// transferOwnership; then the same after the accounts are reverted to the
// state before the miniblock, as a block processor does before trying again.
// The control is the same miniblock without the relayed registration.
func TestQualLanetLeaseMiniBlockWithADRWAExecutionRefusal(t *testing.T) {
	for _, third := range []string{"relayed", "none"} {
		t.Run(third, func(t *testing.T) {
			b := lanetBlockNew(t, third)
			snapshot := b.bw.w.store.JournalLen()
			first := b.run(t, 1)
			lanetBlockLog(t, third, first)
			require.NoError(t, b.bw.w.store.RevertToSnapshot(snapshot))
			second := b.run(t, 2)
			lanetBlockLog(t, third, second)
			lanetBlockPinned(t, third, first, second)
		})
	}
}

// The pins: what ProcessMiniBlock did, on Lane E's head 2414c1fa69 merged
// (this commit's base).
func lanetBlockPinned(t *testing.T, third string, first, second *lanetBlockResult) {
	t.Helper()
	for _, r := range []*lanetBlockResult{first, second} {
		// The accepted registration's effects are in the accounts after the
		// call in both cases: the preprocessor does not revert what was
		// processed before the failing transaction.
		require.Equal(t, "CONSUMED", r.IntentStatus, "attempt %d", r.Attempt)
		require.EqualValues(t, 1, r.RegistryCount, "attempt %d", r.Attempt)
		require.Zero(t, r.ProcessedTxs, "attempt %d: no processed hashes are returned", r.Attempt)
		require.False(t, r.Bool, "attempt %d", r.Attempt)
		if third == "relayed" {
			// DEFECTS 24a corrected: the relayed registration is a failed
			// transaction of the miniblock; every transaction is processed
			// and the ordinary transaction after it executes, on both
			// attempts. Before the correction the call returned
			// vm.ErrDRWAExecution with index -1 and the ordinary transaction
			// did not execute.
			require.False(t, r.IsDRWA, "attempt %d", r.Attempt)
			require.Empty(t, r.Err, "attempt %d", r.Attempt)
			require.Equal(t, 3, r.Index, "attempt %d: every transaction processed", r.Attempt)
			require.Equal(t, "successor (transferOwnership executed)", r.AAAOwner, "attempt %d: the ordinary transaction executed", r.Attempt)
		} else {
			require.Empty(t, r.Err, "attempt %d", r.Attempt)
			require.Equal(t, 2, r.Index, "attempt %d: every transaction processed", r.Attempt)
			require.Equal(t, "successor (transferOwnership executed)", r.AAAOwner, "attempt %d", r.Attempt)
		}
	}
	require.Equal(t, first.Err, second.Err, "the second attempt ends as the first")
	require.Equal(t, first.Index, second.Index)
}
