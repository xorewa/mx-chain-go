package processProxy

import (
	"sync"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/processorV2"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	logger "github.com/multiversx/mx-chain-logger-go"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

var log = logger.GetOrCreate("processProxy")

var _ process.SmartContractProcessorFacade = (*scProcessorProxy)(nil)

type configuredProcessor uint8

const (
	procV1 = iota
	procV2
)

type scProcessorProxy struct {
	configuredProcessor configuredProcessor
	args                scrCommon.ArgsNewSmartContractProcessor
	processor           process.SmartContractProcessorFacade
	processorsCache     map[configuredProcessor]process.SmartContractProcessorFacade
	mutRc               sync.RWMutex
}

// TODO -> remove the epochNotifier usage and instead extend EnableEpochsHandler
//   that will notify a new epoch *** after *** all its epoch flags are set

// NewSmartContractProcessorProxy creates a smart contract processor proxy
func NewSmartContractProcessorProxy(args scrCommon.ArgsNewSmartContractProcessor, epochNotifier vmcommon.EpochNotifier) (*scProcessorProxy, error) {
	err := core.CheckHandlerCompatibility(args.EnableEpochsHandler, []core.EnableEpochFlag{
		common.SCProcessorV2Flag,
	})
	if err != nil {
		return nil, err
	}

	proxy := &scProcessorProxy{
		args: scrCommon.ArgsNewSmartContractProcessor{
			DRWAAccountDeletionGuard: args.DRWAAccountDeletionGuard,
			DRWADirectHolderOwner:    args.DRWADirectHolderOwner,

			VmContainer:         args.VmContainer,
			ArgsParser:          args.ArgsParser,
			Hasher:              args.Hasher,
			Marshalizer:         args.Marshalizer,
			AccountsDB:          args.AccountsDB,
			BlockChainHook:      args.BlockChainHook,
			BuiltInFunctions:    args.BuiltInFunctions,
			PubkeyConv:          args.PubkeyConv,
			ShardCoordinator:    args.ShardCoordinator,
			ScrForwarder:        args.ScrForwarder,
			TxFeeHandler:        args.TxFeeHandler,
			EconomicsFee:        args.EconomicsFee,
			TxTypeHandler:       args.TxTypeHandler,
			GasHandler:          args.GasHandler,
			GasSchedule:         args.GasSchedule,
			TxLogsProcessor:     args.TxLogsProcessor,
			BadTxForwarder:      args.BadTxForwarder,
			EnableRoundsHandler: args.EnableRoundsHandler,
			EnableEpochsHandler: args.EnableEpochsHandler,
			EnableEpochs:        args.EnableEpochs,
			VMOutputCacher:      args.VMOutputCacher,
			WasmVMChangeLocker:  args.WasmVMChangeLocker,
			IsGenesisProcessing: args.IsGenesisProcessing,
		},
	}
	if check.IfNil(epochNotifier) {
		return nil, process.ErrNilEpochNotifier
	}

	proxy.processorsCache = make(map[configuredProcessor]process.SmartContractProcessorFacade)

	err = proxy.createProcessorV1()
	if err != nil {
		return nil, err
	}

	err = proxy.createProcessorV2()
	if err != nil {
		return nil, err
	}

	epochNotifier.RegisterNotifyHandler(proxy)

	return proxy, nil
}

func (proxy *scProcessorProxy) createProcessorV1() error {
	processor, err := smartContract.NewSmartContractProcessor(proxy.args)
	proxy.processorsCache[procV1] = processor
	return err
}

func (proxy *scProcessorProxy) createProcessorV2() error {
	processor, err := processorV2.NewSmartContractProcessorV2(proxy.args)
	proxy.processorsCache[procV2] = processor
	return err
}

func (proxy *scProcessorProxy) setActiveProcessorV1() {
	proxy.setActiveProcessor(procV1)
}

func (proxy *scProcessorProxy) setActiveProcessorV2() {
	proxy.setActiveProcessor(procV2)
}

func (proxy *scProcessorProxy) setActiveProcessor(version configuredProcessor) {
	log.Info("processorProxy", "configured", version)
	proxy.configuredProcessor = version
	proxy.processor = proxy.processorsCache[version]
}

func (proxy *scProcessorProxy) getProcessor() process.SmartContractProcessorFacade {
	proxy.mutRc.RLock()
	defer proxy.mutRc.RUnlock()
	return proxy.processor
}

// ExecuteSmartContractTransaction delegates to selected processor
func (proxy *scProcessorProxy) ExecuteSmartContractTransaction(tx data.TransactionHandler, acntSrc, acntDst state.UserAccountHandler) (vmcommon.ReturnCode, error) {
	return proxy.getProcessor().ExecuteSmartContractTransaction(tx, acntSrc, acntDst)
}

// ExecuteBuiltInFunction delegates to selected processor
func (proxy *scProcessorProxy) ExecuteBuiltInFunction(tx data.TransactionHandler, acntSrc, acntDst state.UserAccountHandler) (vmcommon.ReturnCode, error) {
	return proxy.getProcessor().ExecuteBuiltInFunction(tx, acntSrc, acntDst)
}

// DRWAOriginalSelectorsConfigured reports the immutable construction-time
// owner binding without consulting the epoch-selected processor or its lock.
func (proxy *scProcessorProxy) DRWAOriginalSelectorsConfigured() bool {
	return !check.IfNil(proxy.args.DRWADirectHolderOwner)
}

// SelectDRWADirectHolderOriginal is the original transaction owner's narrow
// route selection. The legacy processor has no regulated value owner.
func (proxy *scProcessorProxy) SelectDRWADirectHolderOriginal(tx *transaction.Transaction) bool {
	owner, ok := proxy.getProcessor().(interface {
		SelectDRWADirectHolderOriginal(*transaction.Transaction) bool
	})
	return ok && owner.SelectDRWADirectHolderOriginal(tx)
}

// SelectDRWAHolderDecisionOriginal uses the installed original decision
// owner on the existing V2 facade; the value selector is independent.
func (proxy *scProcessorProxy) SelectDRWAHolderDecisionOriginal(tx *transaction.Transaction) bool {
	owner, ok := proxy.getProcessor().(interface {
		SelectDRWAHolderDecisionOriginal(*transaction.Transaction) bool
	})
	return ok && owner.SelectDRWAHolderDecisionOriginal(tx)
}

// ExecuteDRWAHolderDecisionOriginal delegates the authenticated original to
// its actual V2 native payment/terminal owner, never to generic VM dispatch.
func (proxy *scProcessorProxy) ExecuteDRWAHolderDecisionOriginal(tx *transaction.Transaction,
	sender, destination state.UserAccountHandler, auth *nativeTx.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	owner, ok := proxy.getProcessor().(interface {
		ExecuteDRWAHolderDecisionOriginal(*transaction.Transaction, state.UserAccountHandler, state.UserAccountHandler, *nativeTx.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error)
	})
	if !ok {
		return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
	}
	return owner.ExecuteDRWAHolderDecisionOriginal(tx, sender, destination, auth)
}

// ExecuteDRWADirectHolderOriginal retains the V2 native payment, outcome and
// fee/refund owner. It never falls back to the public builtin dispatcher.
func (proxy *scProcessorProxy) ExecuteDRWADirectHolderOriginal(tx *transaction.Transaction, acntSrc, acntDst state.UserAccountHandler,
	auth *nativeTx.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	owner, ok := proxy.getProcessor().(interface {
		ExecuteDRWADirectHolderOriginal(*transaction.Transaction, state.UserAccountHandler, state.UserAccountHandler, *nativeTx.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error)
	})
	if !ok {
		return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
	}
	return owner.ExecuteDRWADirectHolderOriginal(tx, acntSrc, acntDst, auth)
}

// ExecuteDRWANativeDestinationOriginal hands the original to the selected
// processor's destination evidence owner. The legacy or incompletely bound
// processor has no authority to fall back to the ordinary builtin path.
func (proxy *scProcessorProxy) ExecuteDRWANativeDestinationOriginal(tx *transaction.Transaction, destination state.UserAccountHandler,
	hash []byte) (vmcommon.ReturnCode, error) {
	owner, ok := proxy.getProcessor().(interface {
		ExecuteDRWANativeDestinationOriginal(*transaction.Transaction, state.UserAccountHandler, []byte) (vmcommon.ReturnCode, error)
	})
	if !ok {
		return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
	}
	return owner.ExecuteDRWANativeDestinationOriginal(tx, destination, hash)
}

// ExecuteDRWANativeDestinationOriginalWithReservation carries the existing
// incoming preprocessor's checked native resource observation to the same V2
// recipient owner. The legacy route has no corresponding application.
func (proxy *scProcessorProxy) ExecuteDRWANativeDestinationOriginalWithReservation(tx *transaction.Transaction,
	destination state.UserAccountHandler, hash []byte, gas uint64) (vmcommon.ReturnCode, error) {
	owner, ok := proxy.getProcessor().(interface {
		ExecuteDRWANativeDestinationOriginalWithReservation(*transaction.Transaction, state.UserAccountHandler, []byte, uint64) (vmcommon.ReturnCode, error)
	})
	if !ok {
		return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
	}
	return owner.ExecuteDRWANativeDestinationOriginalWithReservation(tx, destination, hash, gas)
}

// DeploySmartContract delegates to selected processor
func (proxy *scProcessorProxy) DeploySmartContract(tx data.TransactionHandler, acntSrc state.UserAccountHandler) (vmcommon.ReturnCode, error) {
	return proxy.getProcessor().DeploySmartContract(tx, acntSrc)
}

// ProcessIfError delegates to selected processor
func (proxy *scProcessorProxy) ProcessIfError(acntSnd state.UserAccountHandler, txHash []byte, tx data.TransactionHandler, returnCode string, returnMessage []byte, snapshot int, gasLocked uint64) error {
	return proxy.getProcessor().ProcessIfError(acntSnd, txHash, tx, returnCode, returnMessage, snapshot, gasLocked)
}

// IsPayable delegates to selected processor
func (proxy *scProcessorProxy) IsPayable(sndAddress []byte, recvAddress []byte) (bool, error) {
	return proxy.getProcessor().IsPayable(sndAddress, recvAddress)
}

// ProcessSmartContractResult delegates to selected processor
func (proxy *scProcessorProxy) ProcessSmartContractResult(scr *smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error) {
	return proxy.getProcessor().ProcessSmartContractResult(scr)
}

// CheckBuiltinFunctionIsExecutable delegates to selected professor
func (proxy *scProcessorProxy) CheckBuiltinFunctionIsExecutable(expectedBuiltinFunction string, tx data.TransactionHandler) error {
	return proxy.getProcessor().CheckBuiltinFunctionIsExecutable(expectedBuiltinFunction, tx)
}

// IsInterfaceNil returns true if there is no value under the interface
func (proxy *scProcessorProxy) IsInterfaceNil() bool {
	return proxy == nil
}

// EpochConfirmed is called whenever a new epoch is confirmed
func (proxy *scProcessorProxy) EpochConfirmed(epoch uint32, _ uint64) {
	proxy.mutRc.Lock()
	defer proxy.mutRc.Unlock()

	if proxy.args.EnableEpochsHandler.IsFlagEnabledInEpoch(common.SCProcessorV2Flag, epoch) {
		proxy.setActiveProcessorV2()
		return
	}

	proxy.setActiveProcessorV1()
}

// ExecuteSmartContractTransactionWithDRWA preserves the selected processor and
// forwards explicit native validation without manufacturing an operation owner.
func (proxy *scProcessorProxy) ExecuteSmartContractTransactionWithDRWA(tx data.TransactionHandler,
	acntSrc, acntDst state.UserAccountHandler, validation any) (vmcommon.ReturnCode, error) {
	processor := proxy.getProcessor()
	native, ok := processor.(interface {
		ExecuteSmartContractTransactionWithDRWA(data.TransactionHandler, state.UserAccountHandler, state.UserAccountHandler, any) (vmcommon.ReturnCode, error)
	})
	if !ok {
		return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
	}
	return native.ExecuteSmartContractTransactionWithDRWA(tx, acntSrc, acntDst, validation)
}

// WithDRWANativeTransaction captures the qualified processor once. The
// unconfigured observation returns no executor, preserving native reselection.
func (proxy *scProcessorProxy) WithDRWANativeTransaction(tx data.TransactionHandler, validation any,
	execute func(vm.DRWANativeSCExecutor) (vmcommon.ReturnCode, error)) (vmcommon.ReturnCode, error) {
	native, ok := proxy.getProcessor().(vm.DRWANativeTransactionContext)
	if !ok {
		return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
	}
	return native.WithDRWANativeTransaction(tx, validation, execute)
}
