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
	"github.com/multiversx/mx-chain-core-go/data/block"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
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
}

func newClosingLeaseWorld(t *testing.T, callData string) *closingLeaseWorld {
	t.Helper()
	scenario := "bind_control"
	cfg, err := common.LoadMainConfig(filepath.Join("..", "..", "cmd", "node", "config", "config.toml"))
	require.NoError(t, err)
	ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body)
	flags := qualCandidateFlags(t, ec, ec.EnableEpochs.SupernovaEnableEpoch)
	key, pub := qualNativeAccountKeyGen.GeneratePair()
	sender, err := pub.ToByteArray()
	require.NoError(t, err)
	regulated := scenario == "regulated" || scenario == "regulated_v1"
	count := make([]byte, 8)
	if regulated {
		count[7] = 2
	}
	token := []byte("AAA-abcdef")
	successor := bytes.Repeat([]byte{2}, 32)
	f := qualRegistryTransportWithSetup(t, false, count, []byte{1}, false, func(accounts state.AccountsAdapter) {
		a, e := accounts.LoadAccount(core.ESDTSCAddress)
		require.NoError(t, e)
		body, e := (&marshal.GogoProtoMarshalizer{}).Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: bytes.Clone(sender), TokenName: []byte("TokenName"), TickerName: []byte("AAA"), TokenType: []byte(core.FungibleESDT), CanChangeOwner: true})
		require.NoError(t, e)
		require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue(token, body))
		require.NoError(t, accounts.SaveAccount(a))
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
	if strings.HasPrefix(scenario, "pool_baseline") {
		classifier = nil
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
	relayed, bind := scenario == "relayed", strings.HasPrefix(scenario, "bind_")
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
	require.NoError(t, execution.EconomicsHandler.CheckValidityTxValues(tx))
	message, err := tx.GetDataForSigning(qualNativeHexConverter, qualNativeTxSignMarshalizer, qualNativeTxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = qualNativeSingleSigner.Sign(key, message)
	require.NoError(t, err)
	if relayed {
		tx.RelayerSignature, err = qualNativeSingleSigner.Sign(relayerKey, message)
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
	var ended sync.Once
	once := func() { ended.Do(end) }
	t.Cleanup(once)
	return &closingLeaseWorld{candidate: candidate, store: store, tx: actual, receipt: receipt, runtime: physical.runtime,
		hash: intercepted.Hash(), parser: parser, end: once}
}
