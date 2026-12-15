package drwa

import (
	"bytes"
	"fmt"
	"math/big"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/guardian"
	"github.com/multiversx/mx-chain-go/process/interceptors"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// closingLeaseWorld is the world of TestQualNativeCandidateOriginalTransactionConnection,
// scenario bind_control, built once as a value: a real metachain store with
// the registration candidate, the real system VM and blockchain hook inside
// an evaluated header, and one signed original transaction to the governance
// contract with its sealed native validation receipt. The construction is
// that test's, unchanged apart from being a function.
type closingLeaseWorld struct {
	candidate *registrationCandidate
	store     *qualRegistrationCandidateStore
	tx        *nativeTx.Transaction
	receipt   *nativeValidation.NativeValidationReceipt
	runtime   vmcommon.VMExecutionHandler
	hash      []byte
	parser    process.ArgumentsParser
	// end closes the header evaluation.
	end func()
	// header is the evaluated block; hook the header-time source of the world.
	header *block.MetaBlockV3
	hook   HeaderTimeSource
	// execute runs the original through the world's real smart-contract
	// processor, as the transaction processor does for a metachain destination.
	execute func(destination state.UserAccountHandler) (vmcommon.ReturnCode, error)
	// processor is the world's real smart-contract processor, for the
	// transactions and results that follow the original in the same block.
	processor process.SmartContractProcessorFacade
	// confirmEpoch notifies the world's epoch subscribers of the evaluated
	// header's epoch, as the block processor does before the block's first
	// transaction: the processor proxy then runs the epoch's version.
	confirmEpoch func()
	// builtIns is the built-in container of the world's processor.
	builtIns vmcommon.BuiltInFunctionContainer
	// results are the results the processor handed on for the block.
	results func() []data.TransactionHandler
	// Read-only observation of existing synthetic processor fee accumulator.
	fees func() (*big.Int, *big.Int)
	// Read-only observation of the physical VM output for native route tests.
	lastOutput func() *vmcommon.VMOutput
	// next builds another original of the same sender (see another).
	next func(t *testing.T, callData []byte, value *big.Int, gas uint64) func(destination state.UserAccountHandler) (vmcommon.ReturnCode, error)
}

// another builds a second lease-bound original of the world's sender - the
// same key, the next nonce, signed, checked by the real intercepted
// transaction, with its receipt - and returns its execution through the same
// processor, on the same store, with no commit in between (for a block that
// holds two originals; Lane S's SP2-18 case O1). The original is plain: not
// relayed, not guarded. The world's own original keeps its nonce; each call
// of another takes the next one.
func (w *closingLeaseWorld) another(t *testing.T, callData []byte, value *big.Int, gas uint64) func(destination state.UserAccountHandler) (vmcommon.ReturnCode, error) {
	t.Helper()
	require.NotNil(t, w.next, "the world was built by newClosingLeaseWorldWith")
	return w.next(t, callData, value, gas)
}

func newClosingLeaseWorld(t *testing.T, callData string) *closingLeaseWorld {
	t.Helper()
	return newClosingLeaseWorldWith(t, callData, nil)
}

// newClosingLeaseWorldWith is newClosingLeaseWorld with a registration of
// SP2-38 as the original transaction: prepare seeds the store for the sender
// the world generated and returns the transaction's data, value and gas; the
// transaction then goes to the ESDT system contract.
// closingLeaseRelayedOriginal makes the next worlds' original transaction a
// relayed one: the same inner sender and call, with a relayer of the sender's
// shard and the relayer's signature. Tests of this package do not run in
// parallel; a test that sets it resets it.
var closingLeaseRelayedOriginal bool

// closingLeaseGuardedOriginal makes the next worlds' original transaction a
// guarded one: the sender's transaction names a guardian, carries the
// guarded option and both signatures, the sender's and the guardian's.
var closingLeaseGuardedOriginal bool

// closingLeaseClassifierWrap, when set, gives the next worlds' system
// contract context this classifier in place of the bare candidate (the
// candidate itself is unchanged everywhere else). A test that sets it resets it.
var closingLeaseClassifierWrap func(*registrationCandidate) vm.DRWATokenClassifier

// The joined emergency fixture shares a store with the F1 metachain block
// chain, whose first executable block is in epoch 4. Other lease tests keep
// the native fixture's original enforcement epoch.
var closingLeaseHeaderEpochOverride uint32

func newClosingLeaseWorldWith(t *testing.T, callData string,
	prepare func(sender []byte, accounts state.AccountsAdapter) (data []byte, value *big.Int, gas uint64)) *closingLeaseWorld {
	t.Helper()
	return newClosingLeaseWorldWithTrie(t, callData, prepare, false)
}

func newClosingLeaseWorldWithTrie(t *testing.T, callData string,
	prepare func(sender []byte, accounts state.AccountsAdapter) (data []byte, value *big.Int, gas uint64), auto bool) *closingLeaseWorld {
	t.Helper()
	scenario := "bind_control"
	cfg, err := common.LoadMainConfig(filepath.Join("..", "..", "cmd", "node", "config", "config.toml"))
	require.NoError(t, err)
	ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body)
	headerEpoch := ec.EnableEpochs.SupernovaEnableEpoch
	if closingLeaseHeaderEpochOverride != 0 {
		headerEpoch = closingLeaseHeaderEpochOverride
	}
	flags := qualCandidateFlags(t, ec, headerEpoch)
	key, pub := qualNativeAccountKeyGen.GeneratePair()
	if geometry := s11GeometryFor(t); geometry != nil && geometry.resources != nil {
		// Stable test-only identity so account positioning, proof sizes and
		// signature verification work are repeatable. No production key.
		key, err = qualNativeAccountKeyGen.PrivateKeyFromByteArray(qualA38Hash([]byte("S11 synthetic activation measurement sender")))
		require.NoError(t, err)
		pub = key.GeneratePublic()
	}
	sender, err := pub.ToByteArray()
	require.NoError(t, err)
	regulated := scenario == "regulated" || scenario == "regulated_v1"
	var preparedData []byte
	var preparedValue *big.Int
	var preparedGas uint64
	count := make([]byte, 8)
	if regulated {
		count[7] = 2
	}
	token := []byte("AAA-abcdef")
	successor := bytes.Repeat([]byte{2}, 32)
	f := qualRegistryTransportWithSetup(t, auto, count, []byte{1}, false, func(accounts state.AccountsAdapter) {
		a, e := accounts.LoadAccount(core.ESDTSCAddress)
		require.NoError(t, e)
		body, e := (&marshal.GogoProtoMarshalizer{}).Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: bytes.Clone(sender), TokenName: []byte("TokenName"), TickerName: []byte("AAA"), TokenType: []byte(core.FungibleESDT), CanChangeOwner: true})
		require.NoError(t, e)
		require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue(token, body))
		require.NoError(t, accounts.SaveAccount(a))
		if prepare != nil {
			preparedData, preparedValue, preparedGas = prepare(sender, accounts)
		}
	})
	transport, err := newRegistryTransport(f.reader, 2, f.limit)
	require.NoError(t, err)
	projection, err := transport.reconstruct(f.anchor, f.count, f.members)
	require.NoError(t, err)
	store := &qualRegistrationCandidateStore{qualNativeStore: &qualNativeStore{AccountsAdapter: f.source, backing: f.backing}}
	coordinator, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	candidate, err := reconstructRegistrationCandidate(store, coordinator, 2, projection)
	require.NoError(t, err)
	notifier := forking.NewGenericEpochNotifier()
	guarded, err := guardian.NewGuardedAccount(&marshal.GogoProtoMarshalizer{}, notifier, qualNativeGuardianDelay)
	require.NoError(t, err)
	locker := &sync.RWMutex{}
	_, hook, pool := qualNativeCreateVMAndBlockchainHookAndDataPool(store, qualNativeCreateMockGasScheduleNotifier(), qualNativeCreateDefaultVMConfig(), coordinator, locker, notifier, flags, &testscommon.ChainHandlerStub{}, guarded, true)
	t.Cleanup(func() { require.NoError(t, hook.Close()); require.NoError(t, pool.Close()) })
	header := &block.MetaBlockV3{Epoch: headerEpoch, TimestampMs: 1000, ChainID: []byte(cfg.GeneralSettings.ChainID)}
	require.NoError(t, hook.SetEpochStartHeader(header))
	install, end, err := hook.BeginDRWAHeaderEvaluation()
	require.NoError(t, err)
	require.NoError(t, install(header))
	trace := []string{}
	var prepared *vmcommon.ContractCallInput
	var output *vmcommon.VMOutput
	var classifier vm.DRWATokenClassifier = candidate
	if strings.HasPrefix(scenario, "pool_baseline") {
		classifier = nil
	}
	if closingLeaseClassifierWrap != nil {
		classifier = closingLeaseClassifierWrap(candidate)
	}
	physical := qualSystemSCNativeObserved(t, store, classifier, hook, func(context vm.ContextHandler) vm.ContextHandler {
		return &qualNativePreludeObserver{ContextHandler: context, trace: &trace, input: &prepared, output: &output}
	})
	container := &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) { return physical.runtime, nil }}
	nativeEpochs := ec.EnableEpochs
	if strings.HasSuffix(scenario, "_v1") {
		// Labelled synthetic selection of the actual V1 processor, while
		// retaining the evaluated post-Supernova native header capability.
		nativeEpochs.SCProcessorV2EnableEpoch = header.Epoch + 1
	}
	fees := postprocess.NewFeeAccumulator()
	execution, err := qualNativeCreateTxProcessorWithOneSCExecutorWithVMs(store, container, hook, fees, coordinator, nativeEpochs, testscommon.GetDefaultRoundsConfig(), locker, pool, notifier, guarded, forking.NewGenericRoundNotifier(), &testscommon.ChainHandlerStub{}, 0.5, true)
	require.NoError(t, err)
	proto := &marshal.GogoProtoMarshalizer{}
	hasher := integrationtests.TestHasher // exact same native fixture factory as SC preparation
	cache, err := storageunit.NewCache(storageFactory.GetCacherFromConfig(cfg.WhiteListerVerifiedTxs))
	require.NoError(t, err)
	t.Cleanup(func() { cache.Clear(); require.NoError(t, cache.Close()) })
	whitelist, err := interceptors.NewWhiteListDataVerifier(cache, 0)
	require.NoError(t, err)
	parser := smartContract.NewArgumentParser()
	version := versioning.NewTxVersionChecker(core.InitialVersionOfTransaction)
	tx := &nativeTx.Transaction{Value: big.NewInt(0), SndAddr: sender, RcvAddr: bytes.Clone(core.ESDTSCAddress), GasPrice: execution.EconomicsHandler.MinGasPrice(), GasLimit: 1000000, Data: []byte(fmt.Sprintf("transferOwnership@%x@%x", token, successor)), ChainID: []byte(cfg.GeneralSettings.ChainID), Version: core.InitialVersionOfTransaction}
	bootstrapDenied := strings.HasPrefix(scenario, "bootstrap_denied")
	registrationDenied := strings.HasPrefix(scenario, "registration_denied")
	if bootstrapDenied {
		tx.Data = []byte("DRWARegisterBootstrapIntent@01@02")
	}
	if registrationDenied {
		tx.Data = []byte("DRWARegisterToken@01@02")
	}
	// SP2-23, TA-SP2-23-1-2: a relayed original, and a reserved name
	// under an authentic receipt at a contract other than the ESDT one.
	relayed, bind := scenario == "relayed" || closingLeaseRelayedOriginal, strings.HasPrefix(scenario, "bind_") && prepare == nil
	if prepare != nil {
		tx.Data, tx.Value, tx.GasLimit = preparedData, preparedValue, preparedGas
	}
	relayerKey := key
	if relayed {
		for {
			candidateKey, candidatePub := qualNativeAccountKeyGen.GeneratePair()
			address, e := candidatePub.ToByteArray()
			require.NoError(t, e)
			if coordinator.SameShard(address, sender) {
				relayerKey, tx.RelayerAddr = candidateKey, address
				break
			}
		}
	}
	if bind {
		tx.RcvAddr = bytes.Clone(vm.GovernanceSCAddress)
		tx.Data = []byte(strings.TrimPrefix(scenario, "bind_") + "@01@02")
		require.False(t, nativeValidation.RequiresDRWANativeValidationReceipt(tx))
	}
	if callData != "" {
		tx.Data = []byte(callData)
	}
	var guardianKey crypto.PrivateKey
	if closingLeaseGuardedOriginal {
		var guardianPub crypto.PublicKey
		guardianKey, guardianPub = qualNativeAccountKeyGen.GeneratePair()
		tx.GuardianAddr, err = guardianPub.ToByteArray()
		require.NoError(t, err)
		tx.Version, tx.Options = 2, tx.Options|nativeTx.MaskGuardedTransaction
		// A guarded transaction pays for its second signature.
		tx.GasLimit += execution.EconomicsHandler.ExtraGasLimitGuardedTx()
	}
	require.NoError(t, execution.EconomicsHandler.CheckValidityTxValues(tx))
	message, err := tx.GetDataForSigning(qualNativeHexConverter, qualNativeTxSignMarshalizer, qualNativeTxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = qualNativeSingleSigner.Sign(key, message)
	require.NoError(t, err)
	if relayed {
		tx.RelayerSignature, err = qualNativeSingleSigner.Sign(relayerKey, message)
		require.NoError(t, err)
	}
	if guardianKey != nil {
		tx.GuardianSignature, err = qualNativeSingleSigner.Sign(guardianKey, message)
		require.NoError(t, err)
	}
	encoded, err := proto.Marshal(tx)
	require.NoError(t, err)
	intercepted, err := nativeValidation.NewInterceptedTransaction(encoded, proto, qualNativeTxSignMarshalizer, hasher, qualNativeAccountKeyGen, qualNativeSingleSigner, qualNativeHexConverter, coordinator, execution.EconomicsHandler, whitelist, parser, tx.ChainID, flags.IsFlagEnabled(common.TransactionSignedWithTxHashFlag), qualNativeTxSignHasher, version, flags)
	require.NoError(t, err)
	require.NoError(t, intercepted.CheckValidity())
	receipt := intercepted.NativeValidationReceipt()
	require.NotNil(t, receipt)
	actual := intercepted.Transaction().(*nativeTx.Transaction)
	candidate.native = &registrationNativeExecution{source: nativeValidation.NativeValidationSource{ProtoMarshalizer: proto, SignMarshalizer: qualNativeTxSignMarshalizer, Hasher: hasher, TxSignHasher: qualNativeTxSignHasher, KeyGen: qualNativeAccountKeyGen, Signer: qualNativeSingleSigner, Converter: qualNativeHexConverter, VersionChecker: version, Coordinator: coordinator, FeeHandler: execution.EconomicsHandler, VerifiedTransactions: whitelist, ArgsParser: parser, EnableEpochsHandler: flags, EnableSignedTxWithHash: flags.IsFlagEnabled(common.TransactionSignedWithTxHashFlag), ChainID: string(tx.ChainID)}, headers: hook, physical: physical.runtime}
	nonce := actual.Nonce
	next := func(t *testing.T, callData []byte, value *big.Int, gas uint64) func(destination state.UserAccountHandler) (vmcommon.ReturnCode, error) {
		t.Helper()
		nonce++
		other := &nativeTx.Transaction{Nonce: nonce, Value: value, SndAddr: bytes.Clone(sender), RcvAddr: bytes.Clone(core.ESDTSCAddress),
			GasPrice: execution.EconomicsHandler.MinGasPrice(), GasLimit: gas, Data: bytes.Clone(callData), ChainID: bytes.Clone(actual.ChainID),
			Version: core.InitialVersionOfTransaction}
		if other.Value == nil {
			other.Value = big.NewInt(0)
		}
		require.NoError(t, execution.EconomicsHandler.CheckValidityTxValues(other))
		signing, signErr := other.GetDataForSigning(qualNativeHexConverter, qualNativeTxSignMarshalizer, qualNativeTxSignHasher)
		require.NoError(t, signErr)
		other.Signature, signErr = qualNativeSingleSigner.Sign(key, signing)
		require.NoError(t, signErr)
		raw, marshalErr := proto.Marshal(other)
		require.NoError(t, marshalErr)
		checked, checkErr := nativeValidation.NewInterceptedTransaction(raw, proto, qualNativeTxSignMarshalizer, hasher, qualNativeAccountKeyGen, qualNativeSingleSigner,
			qualNativeHexConverter, coordinator, execution.EconomicsHandler, whitelist, parser, other.ChainID, flags.IsFlagEnabled(common.TransactionSignedWithTxHashFlag),
			qualNativeTxSignHasher, version, flags)
		require.NoError(t, checkErr)
		require.NoError(t, checked.CheckValidity())
		otherReceipt := checked.NativeValidationReceipt()
		require.NotNil(t, otherReceipt)
		held := checked.Transaction().(*nativeTx.Transaction)
		return func(destination state.UserAccountHandler) (vmcommon.ReturnCode, error) {
			native, ok := execution.NativeSC.(interface {
				ExecuteSmartContractTransactionWithDRWA(data.TransactionHandler, state.UserAccountHandler, state.UserAccountHandler, any) (vmcommon.ReturnCode, error)
			})
			require.True(t, ok)
			notifier.CheckEpoch(header)
			return native.ExecuteSmartContractTransactionWithDRWA(held, nil, destination, otherReceipt)
		}
	}
	var ended sync.Once
	once := func() { ended.Do(end) }
	t.Cleanup(once)
	return &closingLeaseWorld{candidate: candidate, store: store, tx: actual, receipt: receipt, runtime: physical.runtime,
		hash: intercepted.Hash(), parser: parser, end: once, header: header, hook: hook,
		builtIns: hook.GetBuiltinFunctionsContainer(), processor: execution.NativeSC, next: next,
		confirmEpoch: func() { notifier.CheckEpoch(header) },
		fees:         func() (*big.Int, *big.Int) { return fees.GetAccumulatedFees(), fees.GetDeveloperFees() },
		lastOutput:   func() *vmcommon.VMOutput { return output },
		results: func() []data.TransactionHandler {
			return execution.IntermediateTxProc.(interface {
				GetIntermediateTransactions() []data.TransactionHandler
			}).GetIntermediateTransactions()
		},
		execute: func(destination state.UserAccountHandler) (vmcommon.ReturnCode, error) {
			native, ok := execution.NativeSC.(interface {
				ExecuteSmartContractTransactionWithDRWA(data.TransactionHandler, state.UserAccountHandler, state.UserAccountHandler, any) (vmcommon.ReturnCode, error)
			})
			require.True(t, ok)
			notifier.CheckEpoch(header)
			return native.ExecuteSmartContractTransactionWithDRWA(actual, nil, destination, receipt)
		}}
}
