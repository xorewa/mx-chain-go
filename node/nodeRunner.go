package node

import (
	"errors"
	"fmt"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"io"
	"math"
	"math/big"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/gops/agent"
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/core/closing"
	"github.com/multiversx/mx-chain-core-go/core/throttler"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	outportCore "github.com/multiversx/mx-chain-core-go/data/outport"
	logger "github.com/multiversx/mx-chain-logger-go"

	"github.com/multiversx/mx-chain-go/api/gin"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/disabled"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/common/goroutines"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/common/statistics"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/consensus/spos"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	dbLookupFactory "github.com/multiversx/mx-chain-go/dblookupext/factory"
	"github.com/multiversx/mx-chain-go/facade"
	"github.com/multiversx/mx-chain-go/facade/initial"
	mainFactory "github.com/multiversx/mx-chain-go/factory"
	apiComp "github.com/multiversx/mx-chain-go/factory/api"
	bootstrapComp "github.com/multiversx/mx-chain-go/factory/bootstrap"
	consensusComp "github.com/multiversx/mx-chain-go/factory/consensus"
	coreComp "github.com/multiversx/mx-chain-go/factory/core"
	cryptoComp "github.com/multiversx/mx-chain-go/factory/crypto"
	dataComp "github.com/multiversx/mx-chain-go/factory/data"
	heartbeatComp "github.com/multiversx/mx-chain-go/factory/heartbeat"
	networkComp "github.com/multiversx/mx-chain-go/factory/network"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	statusComp "github.com/multiversx/mx-chain-go/factory/status"
	"github.com/multiversx/mx-chain-go/factory/statusCore"
	"github.com/multiversx/mx-chain-go/genesis"
	"github.com/multiversx/mx-chain-go/genesis/parsing"
	"github.com/multiversx/mx-chain-go/health"
	"github.com/multiversx/mx-chain-go/node/metrics"
	"github.com/multiversx/mx-chain-go/outport"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/interceptors"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/state/syncer"
	"github.com/multiversx/mx-chain-go/storage/cache"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	trieStatistics "github.com/multiversx/mx-chain-go/trie/statistics"
	"github.com/multiversx/mx-chain-go/update/trigger"
)

type nextOperationForNode int

const (
	// TODO: remove this after better handling VM versions switching
	// defaultDelayBeforeScQueriesStartInSec represents the default delay before the sc query processor should start to allow external queries
	defaultDelayBeforeScQueriesStartInSec = 120

	maxTimeToClose = 10 * time.Second
	// SoftRestartMessage is the custom message used when the node does a soft restart operation
	SoftRestartMessage = "Shuffled out - soft restart"

	nextOperationShouldRestart nextOperationForNode = 1
	nextOperationShouldStop    nextOperationForNode = 2
)

// nodeRunner holds the node runner configuration and controls running of a node
type nodeRunner struct {
	configs *config.Configs

	drwaOriginalCycleStarted atomic.Bool
	// Private snapshots of the authenticated original record and the derived
	// continuation. A continuation exists only after a completed shuffle-out.
	drwaOriginalStartup       *config.DRWAInitialProgrammeStartup
	drwaOriginalCompanion     config.DRWAInitialProgrammeCompanion
	drwaOriginalCapturePin    [32]byte
	drwaOriginalCaptureRole   uint32
	drwaOriginalCaptureBound  bool
	drwaContinuation          *config.DRWAInitialProgrammeStartup
	drwaContinuationCompanion config.DRWAInitialProgrammeCompanion
	drwaOriginal              *acquiredDRWAOriginal
	d16Transport              *d16qualification.Transport
	drwaC7Sources             processComp.DRWAC7NativeSources
	drwaPrivateProducerInputs *drwa.NativePrivateProducerInputs
	drwaEmergencyRoute        *drwa.EmergencyRouteSelection
}

// NewNodeRunner creates a nodeRunner instance
func NewNodeRunner(cfgs *config.Configs) (*nodeRunner, error) {
	return NewNodeRunnerWithDRWAC7Sources(cfgs, nil)
}

// NewNodeRunnerWithDRWAC7Sources passes the independently appointed native owners
// to the processing factory. The pinned startup profile still controls selection.
func NewNodeRunnerWithDRWAC7Sources(cfgs *config.Configs, sources processComp.DRWAC7NativeSources) (*nodeRunner, error) {
	return NewNodeRunnerWithDRWAC7PrivateInputs(cfgs, sources, nil)
}

// NewNodeRunnerWithDRWAC7PrivateInputs carries one independently selected
// private graph into the processing factory. No CLI default supplies it.
func NewNodeRunnerWithDRWAC7PrivateInputs(cfgs *config.Configs, sources processComp.DRWAC7NativeSources,
	private *drwa.NativePrivateProducerInputs) (*nodeRunner, error) {
	if cfgs == nil {
		return nil, fmt.Errorf("nil configs provided")
	}
	if err := ValidateDRWAStartupMode(cfgs); err != nil {
		return nil, err
	}

	if private != nil && sources == nil {
		return nil, drwa.ErrNativePrivateProducerInputs
	}
	runner := &nodeRunner{configs: cfgs, drwaC7Sources: sources,
		drwaPrivateProducerInputs: private.Clone()}
	if startup := cfgs.DRWAInitialProgrammeStartup; startup != nil && startup.Persisted {
		if err := validateDRWARestartStore(cfgs); err != nil {
			return nil, err
		}
	} else if startup != nil {
		if err := processComp.CheckDRWAStartupHistory(startup, cfgs.GeneralConfig); err != nil {
			return nil, err
		}
		acquired, err := acquireDRWAOriginal(cfgs)
		if err != nil {
			return nil, err
		}
		runner.drwaOriginal = acquired
		runner.drwaOriginalStartup = startup.Clone()
		runner.drwaOriginalCompanion = cfgs.DRWAInitialProgrammeCompanion
		runner.d16Transport = acquired.d16Transport
	}
	return runner, nil
}

// NewNodeRunnerWithDRWAC7AndEmergency carries one explicitly selected payer,
// tariff and proof pair into the existing processing assembly. The CLI calls
// the nil-selection constructor until an appointed source supplies that case.
func NewNodeRunnerWithDRWAC7AndEmergency(cfgs *config.Configs, sources processComp.DRWAC7NativeSources,
	emergency *drwa.EmergencyRouteSelection) (*nodeRunner, error) {
	if cfgs == nil {
		return nil, fmt.Errorf("nil configs provided")
	}
	if emergency != nil && cfgs.DRWAInitialProgrammeStartup == nil {
		return nil, drwa.ErrEmergencyHead
	}
	runner, err := NewNodeRunnerWithDRWAC7Sources(cfgs, sources)
	if err != nil {
		return nil, err
	}
	runner.drwaEmergencyRoute = drwa.CloneEmergencyRouteSelection(emergency)
	return runner, nil
}

// AttachD16QualificationLogger uses only the CLI's existing successful configured
// file-logger route. Ordinary runners have no qualification transport.
func (nr *nodeRunner) AttachD16QualificationLogger(log logger.Logger) error {
	return nr.d16Transport.Attach(log)
}

// ValidateDRWAStartupMode refuses unqualified modes and checks the loaded
// configuration before native providers can write during discovery.
func ValidateDRWAStartupMode(configs *config.Configs) error {
	if configs == nil {
		return drwa.ErrDeploymentIdentity
	}
	startup := configs.DRWAInitialProgrammeStartup
	if startup == nil && configs.GeneralConfig != nil && configs.GeneralConfig.GeneralSettings.DRWADeploymentIdentity != nil {
		return drwa.ErrDeploymentIdentity
	}
	if startup != nil {
		if configs.GeneralConfig != nil && (configs.GeneralConfig.Hardfork.AfterHardFork || configs.GeneralConfig.HardforkRecoveryCheckpoint.Enabled) ||
			configs.ImportDbConfig != nil && configs.ImportDbConfig.IsImportDBMode ||
			configs.FlagsConfig != nil && (configs.FlagsConfig.CleanupStorage || configs.FlagsConfig.ForceStartFromNetwork || configs.FlagsConfig.EnableGops || configs.FlagsConfig.RepopulateTokensSupplies) {
			return drwa.ErrDeploymentIdentity
		}
		if startup.Persisted || startup.SelectedConfiguration != nil {
			if configs.FlagsConfig == nil || configs.FlagsConfig.BootstrapRoundIndex != math.MaxUint64 {
				return drwa.ErrDeploymentIdentity
			}
			if err := processComp.CheckDRWAStartupHistory(startup, configs.GeneralConfig); err != nil {
				return err
			}
		} else if err := coreComp.CheckDRWAExclusionHistory(nil, configs.GeneralConfig, coreComp.DRWAExclusionHistoryOriginalGenesis); err != nil {
			return fmt.Errorf("%w: %w", drwa.ErrDeploymentIdentity, err)
		}
		return validateDRWAActiveStorage(configs.GeneralConfig)
	}
	return nil
}

func validateDRWARestartStore(configs *config.Configs) error {
	if configs.FlagsConfig == nil || configs.GeneralConfig == nil || configs.ImportDbConfig == nil {
		return drwa.ErrDeploymentIdentity
	}
	flags := configs.FlagsConfig
	if !filepath.IsAbs(flags.WorkingDir) || filepath.Clean(flags.WorkingDir) != flags.WorkingDir || flags.WorkingDir != flags.DbDir {
		return drwa.ErrDeploymentIdentity
	}
	paths, err := storageFactory.CreatePathManager(storageFactory.ArgCreatePathManager{WorkingDir: configs.FlagsConfig.DbDir, ChainID: configs.GeneralConfig.GeneralSettings.ChainID})
	if err != nil {
		return err
	}
	path := paths.DatabasePath()
	// Retain the original role's exact backing-layout boundary on restart.
	if filepath.Dir(filepath.Dir(path)) != flags.WorkingDir {
		return drwa.ErrDeploymentIdentity
	}
	if err = processComp.CheckDRWARestartIdentity(path, configs.GeneralConfig.GeneralSettings.DRWADeploymentIdentity, configs.DRWAInitialProgrammeStartup, configs.DRWAInitialProgrammeCompanion, configs.GeneralConfig); err != nil {
		return err
	}
	// Recovery must also execute the exact sealed release when that member
	// is present. This verifies current executable identity, not old history.
	if startup := configs.DRWAInitialProgrammeStartup; startup.ReleaseBinary.Present() {
		_, err = verifyExecutingReleaseBinary(startup.ReleaseBinary)
		return err
	}
	return nil
}

// Start creates and starts the managed components
func (nr *nodeRunner) Start() error {
	configs := nr.configs
	if err := ValidateDRWAStartupMode(configs); err != nil {
		return err
	}
	if startup := configs.DRWAInitialProgrammeStartup; startup != nil && startup.Persisted {
		if err := validateDRWARestartStore(configs); err != nil {
			return err
		}
	}
	flagsConfig := configs.FlagsConfig
	if configs.DRWAInitialProgrammeStartup != nil && flagsConfig.CleanupStorage {
		return drwa.ErrDeploymentIdentity
	}
	configurationPaths := configs.ConfigurationPathsHolder
	chanStopNodeProcess := make(chan endProcess.ArgEndProcess, 1)

	enableGopsIfNeeded(flagsConfig.EnableGops)

	var err error
	configurationPaths.Nodes, err = nr.getNodesFileName()
	if err != nil {
		return err
	}

	log.Debug("config", "file", configurationPaths.Nodes)
	log.Debug("config", "file", configurationPaths.Genesis)

	log.Info("starting node", "version", flagsConfig.Version, "pid", os.Getpid())

	err = cleanupStorageIfNecessary(flagsConfig.DbDir, flagsConfig.CleanupStorage)
	if err != nil {
		return err
	}

	printEnableEpochs(nr.configs)

	core.DumpGoRoutinesToLog(0, log)

	err = nr.startShufflingProcessLoop(chanStopNodeProcess)
	if err != nil {
		return err
	}

	return nil
}

func printEnableEpochs(configs *config.Configs) {
	var readEpochFor = func(flag string) string {
		return fmt.Sprintf("read enable epoch for %s", flag)
	}

	enableEpochs := configs.EpochConfig.EnableEpochs

	log.Debug(readEpochFor("sc deploy"), "epoch", enableEpochs.SCDeployEnableEpoch)
	log.Debug(readEpochFor("built in functions"), "epoch", enableEpochs.BuiltInFunctionsEnableEpoch)
	log.Debug(readEpochFor("relayed transactions"), "epoch", enableEpochs.RelayedTransactionsEnableEpoch)
	log.Debug(readEpochFor("penalized too much gas"), "epoch", enableEpochs.PenalizedTooMuchGasEnableEpoch)
	log.Debug(readEpochFor("switch jail waiting"), "epoch", enableEpochs.SwitchJailWaitingEnableEpoch)
	log.Debug(readEpochFor("switch hysteresis for min nodes"), "epoch", enableEpochs.SwitchHysteresisForMinNodesEnableEpoch)
	log.Debug(readEpochFor("below signed threshold"), "epoch", enableEpochs.BelowSignedThresholdEnableEpoch)
	log.Debug(readEpochFor("transaction signed with tx hash"), "epoch", enableEpochs.TransactionSignedWithTxHashEnableEpoch)
	log.Debug(readEpochFor("meta protection"), "epoch", enableEpochs.MetaProtectionEnableEpoch)
	log.Debug(readEpochFor("ahead of time gas usage"), "epoch", enableEpochs.AheadOfTimeGasUsageEnableEpoch)
	log.Debug(readEpochFor("gas price modifier"), "epoch", enableEpochs.GasPriceModifierEnableEpoch)
	log.Debug(readEpochFor("repair callback"), "epoch", enableEpochs.RepairCallbackEnableEpoch)
	log.Debug(readEpochFor("max nodes change"), "epoch", enableEpochs.MaxNodesChangeEnableEpoch)
	log.Debug(readEpochFor("block gas and fees re-check"), "epoch", enableEpochs.BlockGasAndFeesReCheckEnableEpoch)
	log.Debug(readEpochFor("staking v2 epoch"), "epoch", enableEpochs.StakingV2EnableEpoch)
	log.Debug(readEpochFor("stake"), "epoch", enableEpochs.StakeEnableEpoch)
	log.Debug(readEpochFor("double key protection"), "epoch", enableEpochs.DoubleKeyProtectionEnableEpoch)
	log.Debug(readEpochFor("esdt"), "epoch", enableEpochs.ESDTEnableEpoch)
	log.Debug(readEpochFor("governance"), "epoch", enableEpochs.GovernanceEnableEpoch)
	log.Debug(readEpochFor("governance disable proposal"), "epoch", enableEpochs.GovernanceDisableProposeEnableEpoch)
	log.Debug(readEpochFor("governance fixes"), "epoch", enableEpochs.GovernanceFixesEnableEpoch)
	log.Debug(readEpochFor("delegation manager"), "epoch", enableEpochs.DelegationManagerEnableEpoch)
	log.Debug(readEpochFor("delegation smart contract"), "epoch", enableEpochs.DelegationSmartContractEnableEpoch)
	log.Debug(readEpochFor("correct last unjailed"), "epoch", enableEpochs.CorrectLastUnjailedEnableEpoch)
	log.Debug(readEpochFor("balance waiting lists"), "epoch", enableEpochs.BalanceWaitingListsEnableEpoch)
	log.Debug(readEpochFor("relayed transactions v2"), "epoch", enableEpochs.RelayedTransactionsV2EnableEpoch)
	log.Debug(readEpochFor("unbond tokens v2"), "epoch", enableEpochs.UnbondTokensV2EnableEpoch)
	log.Debug(readEpochFor("save jailed always"), "epoch", enableEpochs.SaveJailedAlwaysEnableEpoch)
	log.Debug(readEpochFor("validator to delegation"), "epoch", enableEpochs.ValidatorToDelegationEnableEpoch)
	log.Debug(readEpochFor("re-delegate below minimum check"), "epoch", enableEpochs.ReDelegateBelowMinCheckEnableEpoch)
	log.Debug(readEpochFor("increment SCR nonce in multi transfer"), "epoch", enableEpochs.IncrementSCRNonceInMultiTransferEnableEpoch)
	log.Debug(readEpochFor("esdt and NFT multi transfer"), "epoch", enableEpochs.ESDTMultiTransferEnableEpoch)
	log.Debug(readEpochFor("contract global mint and burn"), "epoch", enableEpochs.GlobalMintBurnDisableEpoch)
	log.Debug(readEpochFor("contract transfer role"), "epoch", enableEpochs.ESDTTransferRoleEnableEpoch)
	log.Debug(readEpochFor("compute rewards checkpoint on delegation"), "epoch", enableEpochs.ComputeRewardCheckpointEnableEpoch)
	log.Debug(readEpochFor("esdt NFT create on multiple shards"), "epoch", enableEpochs.ESDTNFTCreateOnMultiShardEnableEpoch)
	log.Debug(readEpochFor("SCR size invariant check"), "epoch", enableEpochs.SCRSizeInvariantCheckEnableEpoch)
	log.Debug(readEpochFor("backward compatibility flag for save key value"), "epoch", enableEpochs.BackwardCompSaveKeyValueEnableEpoch)
	log.Debug(readEpochFor("meta ESDT, financial SFT"), "epoch", enableEpochs.MetaESDTSetEnableEpoch)
	log.Debug(readEpochFor("add tokens to delegation"), "epoch", enableEpochs.AddTokensToDelegationEnableEpoch)
	log.Debug(readEpochFor("multi ESDT transfer on callback"), "epoch", enableEpochs.MultiESDTTransferFixOnCallBackOnEnableEpoch)
	log.Debug(readEpochFor("optimize gas used in cross mini blocks"), "epoch", enableEpochs.OptimizeGasUsedInCrossMiniBlocksEnableEpoch)
	log.Debug(readEpochFor("correct first queued"), "epoch", enableEpochs.CorrectFirstQueuedEpoch)
	log.Debug(readEpochFor("fix out of gas return code"), "epoch", enableEpochs.FixOOGReturnCodeEnableEpoch)
	log.Debug(readEpochFor("remove non updated storage"), "epoch", enableEpochs.RemoveNonUpdatedStorageEnableEpoch)
	log.Debug(readEpochFor("delete delegator data after claim rewards"), "epoch", enableEpochs.DeleteDelegatorAfterClaimRewardsEnableEpoch)
	log.Debug(readEpochFor("optimize nft metadata store"), "epoch", enableEpochs.OptimizeNFTStoreEnableEpoch)
	log.Debug(readEpochFor("create nft through execute on destination by caller"), "epoch", enableEpochs.CreateNFTThroughExecByCallerEnableEpoch)
	log.Debug(readEpochFor("payable by smart contract"), "epoch", enableEpochs.IsPayableBySCEnableEpoch)
	log.Debug(readEpochFor("cleanup informative only SCRs"), "epoch", enableEpochs.CleanUpInformativeSCRsEnableEpoch)
	log.Debug(readEpochFor("storage API cost optimization"), "epoch", enableEpochs.StorageAPICostOptimizationEnableEpoch)
	log.Debug(readEpochFor("esdt: enable epoch for esdt register and set all roles function"), "epoch", enableEpochs.ESDTRegisterAndSetAllRolesEnableEpoch)
	log.Debug(readEpochFor("scheduled mini blocks"), "epoch", enableEpochs.ScheduledMiniBlocksEnableEpoch)
	log.Debug(readEpochFor("correct jailed not unstaked if empty queue"), "epoch", enableEpochs.CorrectJailedNotUnstakedEmptyQueueEpoch)
	log.Debug(readEpochFor("do not return old block in blockchain hook"), "epoch", enableEpochs.DoNotReturnOldBlockInBlockchainHookEnableEpoch)
	log.Debug(readEpochFor("scr size invariant check on built in"), "epoch", enableEpochs.SCRSizeInvariantOnBuiltInResultEnableEpoch)
	log.Debug(readEpochFor("correct check on tokenID for transfer role"), "epoch", enableEpochs.CheckCorrectTokenIDForTransferRoleEnableEpoch)
	log.Debug(readEpochFor("disable check value on exec by caller"), "epoch", enableEpochs.DisableExecByCallerEnableEpoch)
	log.Debug(readEpochFor("fail execution on every wrong API call"), "epoch", enableEpochs.FailExecutionOnEveryAPIErrorEnableEpoch)
	log.Debug(readEpochFor("managed crypto API in wasm vm"), "epoch", enableEpochs.ManagedCryptoAPIsEnableEpoch)
	log.Debug(readEpochFor("refactor contexts"), "epoch", enableEpochs.RefactorContextEnableEpoch)
	log.Debug(readEpochFor("mini block partial execution"), "epoch", enableEpochs.MiniBlockPartialExecutionEnableEpoch)
	log.Debug(readEpochFor("fix async callback arguments list"), "epoch", enableEpochs.FixAsyncCallBackArgsListEnableEpoch)
	log.Debug(readEpochFor("fix old token liquidity"), "epoch", enableEpochs.FixOldTokenLiquidityEnableEpoch)
	log.Debug(readEpochFor("set sender in eei output transfer"), "epoch", enableEpochs.SetSenderInEeiOutputTransferEnableEpoch)
	log.Debug(readEpochFor("refactor peers mini blocks"), "epoch", enableEpochs.RefactorPeersMiniBlocksEnableEpoch)
	log.Debug(readEpochFor("runtime memstore limit"), "epoch", enableEpochs.RuntimeMemStoreLimitEnableEpoch)
	log.Debug(readEpochFor("max blockchainhook counters"), "epoch", enableEpochs.MaxBlockchainHookCountersEnableEpoch)
	log.Debug(readEpochFor("limit validators"), "epoch", enableEpochs.StakeLimitsEnableEpoch)
	log.Debug(readEpochFor("staking v4 step 1"), "epoch", enableEpochs.StakingV4Step1EnableEpoch)
	log.Debug(readEpochFor("staking v4 step 2"), "epoch", enableEpochs.StakingV4Step2EnableEpoch)
	log.Debug(readEpochFor("staking v4 step 3"), "epoch", enableEpochs.StakingV4Step3EnableEpoch)
	log.Debug(readEpochFor("disable relayed transactions v1 v2"), "epoch", enableEpochs.RelayedTransactionsV1V2DisableEpoch)

	gasSchedule := configs.EpochConfig.GasSchedule

	log.Debug(readEpochFor("gas schedule directories paths"), "epoch", gasSchedule.GasScheduleByEpochs)
}

func (nr *nodeRunner) startShufflingProcessLoop(
	chanStopNodeProcess chan endProcess.ArgEndProcess,
) error {
	for {
		log.Debug("\n\n====================Starting managedComponents creation================================")

		shouldStop, err := nr.executeOneComponentCreationCycle(chanStopNodeProcess)
		if shouldStop {
			return err
		}

		nr.shuffleOutStatsAndGC()
	}
}

func (nr *nodeRunner) shuffleOutStatsAndGC() {
	debugConfig := nr.configs.GeneralConfig.Debug.ShuffleOut

	extraMessage := ""
	if debugConfig.CallGCWhenShuffleOut {
		extraMessage = " before running GC"
	}
	if debugConfig.ExtraPrintsOnShuffleOut {
		log.Debug("node statistics"+extraMessage, statistics.GetRuntimeStatistics()...)
	}
	if debugConfig.CallGCWhenShuffleOut {
		log.Debug("running runtime.GC()")
		runtime.GC()
	}
	shouldPrintAnotherNodeStatistics := debugConfig.CallGCWhenShuffleOut && debugConfig.ExtraPrintsOnShuffleOut
	if shouldPrintAnotherNodeStatistics {
		log.Debug("node statistics after running GC", statistics.GetRuntimeStatistics()...)
	}

	nr.doProfileOnShuffleOut()
}

func (nr *nodeRunner) doProfileOnShuffleOut() {
	debugConfig := nr.configs.GeneralConfig.Debug.ShuffleOut
	shouldDoProfile := debugConfig.DoProfileOnShuffleOut && nr.configs.FlagsConfig.UseHealthService
	if !shouldDoProfile {
		return
	}

	log.Debug("running profile job")
	parentPath := filepath.Join(nr.configs.FlagsConfig.WorkingDir, nr.configs.GeneralConfig.Health.FolderPath)
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	err := health.WriteMemoryUseInfo(stats, time.Now(), parentPath, "softrestart")
	log.LogIfError(err)
}

// installDRWAStartupSets is the readiness boundary between native bootstrap
// completion and startup of the remaining components. Ordinary startup does
// not consult the additional readiness capability or bootstrap inputs.
func installDRWAStartupSets(configured bool, coordinator nodesCoordinator.NodesCoordinator, components mainFactory.BootstrapComponentsHolder) error {
	if !configured {
		return nil
	}
	ready, ok := coordinator.(interface {
		InstallDRWABootstrapSets(nodesCoordinator.NodesCoordinatorRegistryHandler, uint32, uint32, uint32) error
	})
	if !ok {
		return fmt.Errorf("DRWA nodes coordinator readiness is unavailable")
	}
	bootstrap := components.EpochBootstrapParams()
	shard := components.ShardCoordinator()
	if replay, available := bootstrap.(interface{ DRWAReplayValidatorEpoch() (uint32, bool) }); available {
		if oldest, known := replay.DRWAReplayValidatorEpoch(); known {
			replayReady, supported := coordinator.(interface {
				InstallDRWABootstrapReplaySets(nodesCoordinator.NodesCoordinatorRegistryHandler, uint32, uint32, uint32, uint32) error
			})
			if !supported {
				return fmt.Errorf("DRWA replay validator readiness is unavailable")
			}
			return replayReady.InstallDRWABootstrapReplaySets(bootstrap.NodesConfig(), bootstrap.Epoch(), shard.NumberOfShards(), shard.SelfId(), oldest)
		}
	}
	return ready.InstallDRWABootstrapSets(bootstrap.NodesConfig(), bootstrap.Epoch(), shard.NumberOfShards(), shard.SelfId())
}

// prepareDRWAComponentCycle runs before any component or storage provider is
// created. The original grant remains single-use; subsequent cycles use the
// independently checked persisted store, not original-genesis admission.
func (nr *nodeRunner) prepareDRWAComponentCycle() error {
	if err := ValidateDRWAStartupMode(nr.configs); err != nil {
		return err
	}
	startup := nr.configs.DRWAInitialProgrammeStartup
	if nr.drwaOriginalStartup != nil {
		expected := nr.drwaOriginalStartup
		expectedCompanion := nr.drwaOriginalCompanion
		if nr.drwaContinuation != nil {
			expected = nr.drwaContinuation
			expectedCompanion = nr.drwaContinuationCompanion
		}
		if !reflect.DeepEqual(startup.Clone(), expected) ||
			!reflect.DeepEqual(nr.configs.DRWAInitialProgrammeCompanion, expectedCompanion) {
			return drwa.ErrDeploymentIdentity
		}
	}
	if startup == nil {
		return nil
	}
	if startup.Persisted {
		if nr.drwaOriginalCycleStarted.Load() && nr.drwaContinuation == nil {
			return drwa.ErrDeploymentIdentity
		}
		if nr.drwaContinuation != nil {
			// Entry 279 requires executable verification on every internal
			// continuation. Legacy original admission alone is insufficient.
			if !startup.ReleaseBinary.Present() {
				return drwa.ErrDeploymentIdentity
			}
			if len(nr.configs.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs) != 0 {
				return drwa.ErrDeploymentIdentity
			}
			if err := checkOriginalBackingStore(nr.drwaOriginal); err != nil {
				return err
			}
		}
		return validateDRWARestartStore(nr.configs)
	}
	if !nr.drwaOriginalCycleStarted.CompareAndSwap(false, true) || nr.drwaOriginal.consume() != nil {
		return drwa.ErrDeploymentIdentity
	}
	return nil
}

// finishComponentCreationCycle is called only after the running node completes
// waitForSignal. A timeout or stop is not a continuation. Entry 279 permits
// using the exact authenticated original record as the retained predecessor;
// it does not authorize another original startup or a new deployment record.
func (nr *nodeRunner) finishComponentCreationCycle(nextOperation nextOperationForNode) (bool, error) {
	if nextOperation != nextOperationShouldRestart {
		return true, nil
	}
	startup := nr.configs.DRWAInitialProgrammeStartup
	if startup == nil || startup.Persisted {
		return false, nil
	}
	if !nr.drwaOriginalCycleStarted.Load() || nr.drwaOriginal == nil || !nr.drwaOriginal.used.Load() ||
		nr.drwaOriginalStartup == nil || !reflect.DeepEqual(startup.Clone(), nr.drwaOriginalStartup) ||
		!reflect.DeepEqual(nr.configs.DRWAInitialProgrammeCompanion, nr.drwaOriginalCompanion) ||
		nr.drwaOriginalStartup.SelectedConfiguration == nil || nr.drwaContinuation != nil || nr.configs.GeneralConfig == nil {
		return true, drwa.ErrDeploymentIdentity
	}
	continuation := nr.drwaOriginalStartup.Clone()
	continuation.Persisted = true
	continuation.PredecessorConfiguration = continuation.SelectedConfiguration.Clone()
	companion := nr.drwaOriginalCompanion
	if !nr.drwaOriginalCaptureBound || nr.drwaOriginalCapturePin == ([32]byte{}) ||
		(companion.PersistedProvenancePin != ([32]byte{}) && companion.PersistedProvenancePin != nr.drwaOriginalCapturePin) ||
		(companion.OriginalRoleBound && companion.OriginalExecutingRole != nr.drwaOriginalCaptureRole) {
		return true, drwa.ErrDeploymentIdentity
	}
	companion.PersistedProvenancePin = nr.drwaOriginalCapturePin
	companion.OriginalExecutingRole = nr.drwaOriginalCaptureRole
	companion.OriginalRoleBound = true

	// Do not change the original sealed input or its caller's configuration.
	configs := *nr.configs
	general := *configs.GeneralConfig
	general.GeneralSettings.DRWAInitialProgrammeInputs = nil
	configs.GeneralConfig = &general
	configs.DRWAInitialProgrammeStartup = continuation.Clone()
	configs.DRWAInitialProgrammeCompanion = companion
	nr.drwaContinuation = continuation
	nr.drwaContinuationCompanion = companion
	nr.configs = &configs
	nr.d16Transport = nil // fresh-only evidence cannot be attributed to a restart
	return false, nil
}

func (nr *nodeRunner) executeOneComponentCreationCycle(
	chanStopNodeProcess chan endProcess.ArgEndProcess,
) (shouldStop bool, returnErr error) {
	if err := nr.prepareDRWAComponentCycle(); err != nil {
		return true, err
	}
	startup := nr.configs.DRWAInitialProgrammeStartup
	originalStartup := startup != nil && !startup.Persisted
	var coreOwner, statusCoreOwner, cryptoOwner, networkOwner, httpOwner io.Closer
	var bootstrapOwner, dataOwner, stateOwner, shufflerOwner, statusOwner io.Closer
	var processOwner, consensusOwner, heartbeatOwner, facadeOwner io.Closer
	var originalProcess drwaOriginalStartupProcess
	var startupNode *Node
	startupHandedOff := false
	if originalStartup {
		defer func() {
			if returnErr != nil && !startupHandedOff {
				if originalProcess != nil {
					returnErr = errors.Join(returnErr, originalProcess.FenceDRWAOriginalStartup())
				}
				returnErr = closeDRWAOriginalGenerationCycle(returnErr, networkOwner, httpOwner, heartbeatOwner, consensusOwner)
				if startupNode != nil {
					startupNode.closeQueryHandlers()
				}
				returnErr = closeDRWAOriginalGenerationCycle(returnErr, processOwner, facadeOwner, bootstrapOwner,
					shufflerOwner, statusOwner, stateOwner, statusCoreOwner, dataOwner, cryptoOwner, coreOwner)
			}
		}()
	}

	goRoutinesNumberStart := runtime.NumGoroutine()

	log.Debug("applying custom configs based on the current architecture")
	ApplyArchCustomConfigs(nr.configs)

	configs := nr.configs
	flagsConfig := configs.FlagsConfig
	configurationPaths := configs.ConfigurationPathsHolder

	log.Debug("creating healthService")
	healthService := health.NewHealthService(configs.GeneralConfig.Health, flagsConfig.WorkingDir)
	if flagsConfig.UseHealthService && !originalStartup {
		healthService.Start()
	}

	log.Debug("creating core components")
	managedCoreComponents, err := nr.CreateManagedCoreComponents(
		chanStopNodeProcess,
	)
	if err != nil {
		return true, err
	}

	coreOwner = managedCoreComponents

	err = config.SanityCheckNodesConfig(managedCoreComponents.GenesisNodesSetup(), configs.EpochConfig.EnableEpochs)
	if err != nil {
		return true, err
	}

	log.Debug("creating status core components")
	managedStatusCoreComponents, err := nr.CreateManagedStatusCoreComponents(managedCoreComponents)
	if err != nil {
		return true, err
	}

	statusCoreOwner = managedStatusCoreComponents

	log.Debug("creating crypto components")
	managedCryptoComponents, err := nr.CreateManagedCryptoComponents(managedCoreComponents)
	if err != nil {
		return true, err
	}

	cryptoOwner = managedCryptoComponents

	log.Debug("creating network components")
	managedNetworkComponents, err := nr.CreateManagedNetworkComponents(managedCoreComponents, managedStatusCoreComponents, managedCryptoComponents)
	if err != nil {
		return true, err
	}

	networkOwner = managedNetworkComponents

	log.Debug("creating metrics before bootstrap")
	err = nr.createMetricsBeforeBootrapping(managedStatusCoreComponents, managedCoreComponents, managedCryptoComponents)
	if err != nil {
		return true, err
	}

	log.Debug("creating disabled API services")
	webServerHandler, err := nr.createHttpServer(managedStatusCoreComponents)
	if err != nil {
		return true, err
	}
	httpOwner = webServerHandler

	log.Debug("creating bootstrap components")
	managedBootstrapComponents, err := nr.CreateManagedBootstrapComponents(
		managedStatusCoreComponents,
		managedCoreComponents,
		managedCryptoComponents,
		managedNetworkComponents,
	)
	if err != nil {
		return true, err
	}

	bootstrapOwner = managedBootstrapComponents

	nr.logInformation(managedCoreComponents, managedCryptoComponents, managedBootstrapComponents)

	log.Debug("creating data components")
	managedDataComponents, err := nr.CreateManagedDataComponents(
		managedStatusCoreComponents,
		managedCoreComponents,
		managedBootstrapComponents,
		managedCryptoComponents,
	)
	if err != nil {
		return true, err
	}

	dataOwner = managedDataComponents

	log.Debug("creating state components")
	managedStateComponents, err := nr.CreateManagedStateComponents(
		managedCoreComponents,
		managedDataComponents,
		managedStatusCoreComponents,
	)
	if err != nil {
		return true, err
	}

	stateOwner = managedStateComponents

	log.Debug("creating metrics")
	// this should be called before setting the storer (done in the managedDataComponents creation)
	err = nr.createMetrics(managedStatusCoreComponents, managedCoreComponents, managedCryptoComponents, managedBootstrapComponents)
	if err != nil {
		return true, err
	}

	log.Debug("registering components in healthService")
	nr.registerDataComponentsInHealthService(healthService, managedDataComponents)

	nodesShufflerOut, err := bootstrapComp.CreateNodesShuffleOut(
		managedCoreComponents.GenesisNodesSetup(),
		configs.GeneralConfig.EpochStartConfig,
		managedCoreComponents.ChanStopNodeProcess(),
		managedCoreComponents.ChainParametersHandler(),
	)
	if err != nil {
		return true, err
	}

	shufflerOwner = nodesShufflerOut

	bootstrapStorer, err := managedDataComponents.StorageService().GetStorer(dataRetriever.BootstrapUnit)
	if err != nil {
		return true, err
	}

	log.Debug("creating nodes coordinator")
	nodesCoordinatorInstance, err := bootstrapComp.CreateNodesCoordinator(
		nodesShufflerOut,
		managedCoreComponents.GenesisNodesSetup(),
		configs.PreferencesConfig.Preferences,
		managedCoreComponents.EpochStartNotifierWithConfirm(),
		managedCryptoComponents.PublicKey(),
		managedCoreComponents.InternalMarshalizer(),
		managedCoreComponents.Hasher(),
		managedCoreComponents.Rater(),
		bootstrapStorer,
		managedCoreComponents.NodesShuffler(),
		managedBootstrapComponents.ShardCoordinator().SelfId(),
		managedBootstrapComponents.EpochBootstrapParams(),
		managedBootstrapComponents.EpochBootstrapParams().Epoch(),
		managedCoreComponents.ChanStopNodeProcess(),
		managedCoreComponents.NodeTypeProvider(),
		managedCoreComponents.EnableEpochsHandler(),
		managedDataComponents.Datapool().CurrentEpochValidatorInfo(),
		managedBootstrapComponents.NodesCoordinatorRegistryFactory(),
		managedCoreComponents.ChainParametersHandler(),
	)
	if err != nil {
		return true, err
	}

	if err = installDRWAStartupSets(configs.DRWAInitialProgrammeStartup != nil, nodesCoordinatorInstance, managedBootstrapComponents); err != nil {
		return true, err
	}
	if configs.DRWAInitialProgrammeStartup != nil {
		retention, ok := nodesCoordinatorInstance.(interface{ RetainDRWACheckpointValidatorSets() })
		if !ok {
			return true, fmt.Errorf("DRWA replay validator retention is unavailable")
		}
		retention.RetainDRWACheckpointValidatorSets()
	}

	log.Debug("starting status pooling components")
	managedStatusComponents, err := nr.CreateManagedStatusComponents(
		managedStatusCoreComponents,
		managedCoreComponents,
		managedNetworkComponents,
		managedBootstrapComponents,
		managedStateComponents,
		nodesCoordinatorInstance,
		configs.ImportDbConfig.IsImportDBMode,
		managedCryptoComponents,
	)
	if err != nil {
		return true, err
	}

	statusOwner = managedStatusComponents

	argsGasScheduleNotifier := forking.ArgsNewGasScheduleNotifier{
		GasScheduleConfig:  configs.EpochConfig.GasSchedule,
		ConfigDir:          configurationPaths.GasScheduleDirectoryName,
		EpochNotifier:      managedCoreComponents.EpochNotifier(),
		WasmVMChangeLocker: managedCoreComponents.WasmVMChangeLocker(),
	}
	gasScheduleNotifier, err := forking.NewGasScheduleNotifier(argsGasScheduleNotifier)
	if err != nil {
		return true, err
	}

	log.Debug("creating process components")
	managedProcessComponents, err := nr.CreateManagedProcessComponents(
		managedCoreComponents,
		managedCryptoComponents,
		managedNetworkComponents,
		managedBootstrapComponents,
		managedStateComponents,
		managedDataComponents,
		managedStatusComponents,
		managedStatusCoreComponents,
		gasScheduleNotifier,
		nodesCoordinatorInstance,
	)
	if err != nil {
		return true, err
	}

	if originalStartup {
		processOwner = managedProcessComponents
		originalProcess, _ = managedProcessComponents.(drwaOriginalStartupProcess)
		capture, ok := managedProcessComponents.(drwaOriginalGenerationCaptureSource)
		if !ok {
			return true, drwa.ErrDeploymentIdentity
		}
		pin, role, captureErr := capture.DRWAOriginalGenerationCapture()
		if captureErr != nil {
			return true, captureErr
		}
		nr.drwaOriginalCapturePin = pin
		nr.drwaOriginalCaptureRole = role
		nr.drwaOriginalCaptureBound = true
	}

	err = addSyncersToAccountsDB(
		configs.GeneralConfig,
		managedCoreComponents,
		managedDataComponents,
		managedStateComponents,
		managedBootstrapComponents,
		managedProcessComponents,
	)
	if err != nil {
		return true, err
	}

	hardforkTrigger := managedProcessComponents.HardforkTrigger()
	err = hardforkTrigger.AddCloser(nodesShufflerOut)
	if err != nil {
		return true, fmt.Errorf("%w when adding nodeShufflerOut in hardForkTrigger", err)
	}

	err = managedStatusComponents.SetForkDetector(managedProcessComponents.ForkDetector())
	if err != nil {
		return true, err
	}

	err = managedStatusComponents.StartPolling()
	if err != nil {
		return true, err
	}

	log.Debug("starting node... executeOneComponentCreationCycle")

	managedConsensusComponents, err := nr.CreateManagedConsensusComponents(
		managedCoreComponents,
		managedNetworkComponents,
		managedCryptoComponents,
		managedDataComponents,
		managedStateComponents,
		managedStatusComponents,
		managedProcessComponents,
		managedStatusCoreComponents,
	)
	if err != nil {
		return true, err
	}

	consensusOwner = managedConsensusComponents

	managedHeartbeatV2Components, err := nr.CreateManagedHeartbeatV2Components(
		managedBootstrapComponents,
		managedCoreComponents,
		managedNetworkComponents,
		managedCryptoComponents,
		managedDataComponents,
		managedProcessComponents,
		managedStatusCoreComponents,
	)

	if err != nil {
		return true, err
	}

	heartbeatOwner = managedHeartbeatV2Components

	log.Debug("creating node structure")
	currentNode, err := CreateNode(
		configs.GeneralConfig,
		managedStatusCoreComponents,
		managedBootstrapComponents,
		managedCoreComponents,
		managedCryptoComponents,
		managedDataComponents,
		managedNetworkComponents,
		managedProcessComponents,
		managedStateComponents,
		managedStatusComponents,
		managedHeartbeatV2Components,
		managedConsensusComponents,
		flagsConfig.BootstrapRoundIndex,
		configs.ImportDbConfig.IsImportDBMode,
	)
	if err != nil {
		return true, err
	}

	startupNode = currentNode

	if managedBootstrapComponents.ShardCoordinator().SelfId() == core.MetachainShardId {
		log.Debug("activating nodesCoordinator's validators indexing")
		indexValidatorsListIfNeeded(
			managedProcessComponents.ShardCoordinator().SelfId(),
			managedStatusComponents.OutportHandler(),
			nodesCoordinatorInstance,
			managedProcessComponents.EpochStartTrigger().Epoch(),
		)
	}

	// this channel will trigger the moment when the sc query service should be able to process VM Query requests
	allowExternalVMQueriesChan := make(chan struct{})

	log.Debug("updating the API service after creating the node facade")
	facadeInstance, err := nr.createApiFacade(currentNode, webServerHandler, gasScheduleNotifier, allowExternalVMQueriesChan)
	facadeOwner = facadeInstance
	if err != nil {
		return true, err
	}

	log.Info("application is now running")
	if d16qualification.Enabled && startup != nil && !startup.Persisted {
		var retention *d16qualification.RetainedACKEvidence
		if supplier, ok := managedProcessComponents.(interface {
			D16RetainedACKEvidence() *d16qualification.RetainedACKEvidence
		}); ok {
			retention = supplier.D16RetainedACKEvidence()
		}
		nr.observeD16PostStartup(nr.d16Transport.Observe, time.Now(), managedDataComponents.Blockchain(), retention)
	}

	delayInSecBeforeAllowingVmQueries := configs.GeneralConfig.WebServerAntiflood.VmQueryDelayAfterStartInSec
	if delayInSecBeforeAllowingVmQueries == 0 {
		log.Warn("WebServerAntiflood.VmQueryDelayAfterStartInSec value not set. will use default", "default", defaultDelayBeforeScQueriesStartInSec)
		delayInSecBeforeAllowingVmQueries = defaultDelayBeforeScQueriesStartInSec
	}
	// TODO: remove this and treat better the VM versions switching
	go func(statusHandler core.AppStatusHandler) {
		time.Sleep(time.Duration(delayInSecBeforeAllowingVmQueries) * time.Second)
		close(allowExternalVMQueriesChan)
		statusHandler.SetStringValue(common.MetricAreVMQueriesReady, strconv.FormatBool(true))
	}(managedStatusCoreComponents.AppStatusHandler())

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)

	// closeComponentsDelay is needed because of pruning. To avoid removing data that will be needed when the node restarts,
	// block pruning and then wait for a duration of one round before closing the components so that the info that is needed
	// for the restart is persisted to storage.
	closeComponentsDelay := time.Millisecond * time.Duration(managedCoreComponents.ChainParametersHandler().CurrentChainParameters().RoundDuration)

	// Every fallible startup step succeeded. The normal shutdown path now
	// owns the component set.
	if originalStartup {
		if originalProcess != nil {
			originalProcess.CompleteDRWAOriginalStartup()
		}
		if flagsConfig.UseHealthService {
			healthService.Start()
		}
		startupHandedOff = true
	}

	nextOperation := waitForSignal(
		sigs,
		managedCoreComponents.ChanStopNodeProcess(),
		healthService,
		facadeInstance,
		webServerHandler,
		currentNode,
		goRoutinesNumberStart,
		managedCoreComponents.ClosingNodeStarted(),
		closeComponentsDelay,
		managedConsensusComponents,
		managedProcessComponents.ExecutionManager(),
	)

	return nr.finishComponentCreationCycle(nextOperation)
}

func addSyncersToAccountsDB(
	config *config.Config,
	coreComponents mainFactory.CoreComponentsHolder,
	dataComponents mainFactory.DataComponentsHolder,
	stateComponents mainFactory.StateComponentsHolder,
	bootstrapComponents mainFactory.BootstrapComponentsHolder,
	processComponents mainFactory.ProcessComponentsHolder,
) error {
	selfId := bootstrapComponents.ShardCoordinator().SelfId()
	if selfId == core.MetachainShardId {
		stateSyncer, err := getValidatorAccountSyncer(
			config,
			coreComponents,
			dataComponents,
			stateComponents,
			processComponents,
		)
		if err != nil {
			return err
		}

		err = stateComponents.PeerAccounts().SetSyncer(stateSyncer)
		if err != nil {
			return err
		}

		err = stateComponents.PeerAccounts().StartSnapshotIfNeeded()
		if err != nil {
			return err
		}
	}

	stateSyncer, err := getUserAccountSyncer(
		config,
		coreComponents,
		dataComponents,
		stateComponents,
		bootstrapComponents,
		processComponents,
	)
	if err != nil {
		return err
	}
	err = stateComponents.AccountsAdapter().SetSyncer(stateSyncer)
	if err != nil {
		return err
	}

	return stateComponents.AccountsAdapter().StartSnapshotIfNeeded()
}

func getUserAccountSyncer(
	config *config.Config,
	coreComponents mainFactory.CoreComponentsHolder,
	dataComponents mainFactory.DataComponentsHolder,
	stateComponents mainFactory.StateComponentsHolder,
	bootstrapComponents mainFactory.BootstrapComponentsHolder,
	processComponents mainFactory.ProcessComponentsHolder,
) (process.AccountsDBSyncer, error) {
	maxTrieLevelInMemory := config.StateTriesConfig.MaxStateTrieLevelInMemory
	userTrie := stateComponents.TriesContainer().Get([]byte(dataRetriever.UserAccountsUnit.String()))
	storageManager := userTrie.GetStorageManager()

	thr, err := throttler.NewNumGoRoutinesThrottler(int32(config.TrieSync.NumConcurrentTrieSyncers))
	if err != nil {
		return nil, err
	}

	args := syncer.ArgsNewUserAccountsSyncer{
		ArgsNewBaseAccountsSyncer: getBaseAccountSyncerArgs(
			config,
			coreComponents,
			dataComponents,
			processComponents,
			storageManager,
			maxTrieLevelInMemory,
		),
		ShardId:                bootstrapComponents.ShardCoordinator().SelfId(),
		Throttler:              thr,
		AddressPubKeyConverter: coreComponents.AddressPubKeyConverter(),
	}

	return syncer.NewUserAccountsSyncer(args)
}

func getValidatorAccountSyncer(
	config *config.Config,
	coreComponents mainFactory.CoreComponentsHolder,
	dataComponents mainFactory.DataComponentsHolder,
	stateComponents mainFactory.StateComponentsHolder,
	processComponents mainFactory.ProcessComponentsHolder,
) (process.AccountsDBSyncer, error) {
	maxTrieLevelInMemory := config.StateTriesConfig.MaxPeerTrieLevelInMemory
	peerTrie := stateComponents.TriesContainer().Get([]byte(dataRetriever.PeerAccountsUnit.String()))
	storageManager := peerTrie.GetStorageManager()

	args := syncer.ArgsNewValidatorAccountsSyncer{
		ArgsNewBaseAccountsSyncer: getBaseAccountSyncerArgs(
			config,
			coreComponents,
			dataComponents,
			processComponents,
			storageManager,
			maxTrieLevelInMemory,
		),
	}

	return syncer.NewValidatorAccountsSyncer(args)
}

func getBaseAccountSyncerArgs(
	config *config.Config,
	coreComponents mainFactory.CoreComponentsHolder,
	dataComponents mainFactory.DataComponentsHolder,
	processComponents mainFactory.ProcessComponentsHolder,
	storageManager common.StorageManager,
	maxTrieLevelInMemory uint,
) syncer.ArgsNewBaseAccountsSyncer {
	return syncer.ArgsNewBaseAccountsSyncer{
		Hasher:                            coreComponents.Hasher(),
		Marshalizer:                       coreComponents.InternalMarshalizer(),
		TrieStorageManager:                storageManager,
		RequestHandler:                    processComponents.RequestHandler(),
		Timeout:                           common.TimeoutGettingTrieNodes,
		Cacher:                            dataComponents.Datapool().TrieNodes(),
		MaxTrieLevelInMemory:              maxTrieLevelInMemory,
		MaxHardCapForMissingNodes:         config.TrieSync.MaxHardCapForMissingNodes,
		TrieSyncerVersion:                 config.TrieSync.TrieSyncerVersion,
		CheckNodesOnDisk:                  true,
		UserAccountsSyncStatisticsHandler: trieStatistics.NewTrieSyncStatistics(),
		AppStatusHandler:                  disabled.NewAppStatusHandler(),
		EnableEpochsHandler:               coreComponents.EnableEpochsHandler(),
	}
}

func (nr *nodeRunner) createApiFacade(
	currentNode *Node,
	upgradableHttpServer shared.UpgradeableHttpServerHandler,
	gasScheduleNotifier common.GasScheduleNotifierAPI,
	allowVMQueriesChan chan struct{},
) (closing.Closer, error) {
	configs := nr.configs
	startup := configs.DRWAInitialProgrammeStartup
	originalStartup := startup != nil && !startup.Persisted

	log.Debug("creating api resolver structure")

	apiResolverArgs := &apiComp.ApiResolverArgs{
		Configs:              configs,
		CoreComponents:       currentNode.coreComponents,
		DataComponents:       currentNode.dataComponents,
		StateComponents:      currentNode.stateComponents,
		BootstrapComponents:  currentNode.bootstrapComponents,
		CryptoComponents:     currentNode.cryptoComponents,
		ProcessComponents:    currentNode.processComponents,
		StatusCoreComponents: currentNode.statusCoreComponents,
		GasScheduleNotifier:  gasScheduleNotifier,
		Bootstrapper:         currentNode.consensusComponents.Bootstrapper(),
		AllowVMQueriesChan:   allowVMQueriesChan,
		StatusComponents:     currentNode.statusComponents,
		ProcessingMode:       common.GetNodeProcessingMode(nr.configs.ImportDbConfig),
	}

	apiResolver, err := apiComp.CreateApiResolver(apiResolverArgs)
	if err != nil {
		return nil, err
	}

	log.Debug("creating multiversx node facade")

	flagsConfig := configs.FlagsConfig

	argNodeFacade := facade.ArgNodeFacade{
		Node:                   currentNode,
		ApiResolver:            apiResolver,
		RestAPIServerDebugMode: flagsConfig.EnableRestAPIServerDebugMode,
		WsAntifloodConfig:      configs.GeneralConfig.WebServerAntiflood,
		FacadeConfig: config.FacadeConfig{
			RestApiInterface:            flagsConfig.RestApiInterface,
			PprofEnabled:                flagsConfig.EnablePprof,
			P2PPrometheusMetricsEnabled: flagsConfig.P2PPrometheusMetricsEnabled,
			TxCacheSelectionConfig:      configs.GeneralConfig.TxCacheSelection,
		},
		ApiRoutesConfig:  *configs.ApiRoutesConfig,
		AccountsStateAPI: currentNode.stateComponents.AccountsAdapterAPI(),
		Blockchain:       currentNode.dataComponents.Blockchain(),
	}

	ef, err := facade.NewNodeFacade(argNodeFacade)
	if err != nil {
		err = fmt.Errorf("%w while creating NodeFacade", err)
		if originalStartup {
			return apiResolver, err
		}
		return nil, err
	}

	ef.SetSyncer(currentNode.coreComponents.SyncTimer())

	err = upgradableHttpServer.UpdateFacade(ef)
	if err != nil {
		if originalStartup {
			return ef, err
		}
		return nil, err
	}

	log.Debug("updated node facade")

	log.Trace("starting background services")

	return ef, nil
}

func (nr *nodeRunner) createHttpServer(managedStatusCoreComponents mainFactory.StatusCoreComponentsHolder) (shared.UpgradeableHttpServerHandler, error) {
	if check.IfNil(managedStatusCoreComponents) {
		return nil, ErrNilStatusHandler
	}

	argsInitialNodeFacade := initial.ArgInitialNodeFacade{
		ApiInterface:                nr.configs.FlagsConfig.RestApiInterface,
		PprofEnabled:                nr.configs.FlagsConfig.EnablePprof,
		P2PPrometheusMetricsEnabled: nr.configs.FlagsConfig.P2PPrometheusMetricsEnabled,
		StatusMetricsHandler:        managedStatusCoreComponents.StatusMetrics(),
	}
	initialFacade, err := initial.NewInitialNodeFacade(argsInitialNodeFacade)
	if err != nil {
		return nil, err
	}

	httpServerArgs := gin.ArgsNewWebServer{
		Facade:          initialFacade,
		ApiConfig:       *nr.configs.ApiRoutesConfig,
		AntiFloodConfig: nr.configs.GeneralConfig.WebServerAntiflood,
		TrieOperations:  nr.configs.GeneralConfig.TrieOperations,
	}

	httpServerWrapper, err := gin.NewGinWebServerHandler(httpServerArgs)
	if err != nil {
		return nil, err
	}

	err = httpServerWrapper.StartHttpServer()
	if err != nil {
		startup := nr.configs.DRWAInitialProgrammeStartup
		if startup != nil && !startup.Persisted {
			err = errors.Join(err, httpServerWrapper.Close())
		}
		return nil, err
	}

	return httpServerWrapper, nil
}

func (nr *nodeRunner) createMetricsBeforeBootrapping(
	statusCoreComponents mainFactory.StatusCoreComponentsHolder,
	coreComponents mainFactory.CoreComponentsHolder,
	cryptoComponents mainFactory.CryptoComponentsHolder,
) error {
	err := metrics.InitInitialMetrics(
		statusCoreComponents.AppStatusHandler(),
		cryptoComponents.PublicKeyString(),
		coreComponents.GenesisNodesSetup(),
		nr.configs.FlagsConfig.Version,
		nr.configs.EconomicsConfig,
		coreComponents.MinTransactionVersion(),
	)
	if err != nil {
		return err
	}

	nr.setMetricsAtInit(statusCoreComponents, coreComponents)

	return nil
}

func (nr *nodeRunner) setMetricsAtInit(
	statusCoreComponents mainFactory.StatusCoreComponentsHolder,
	coreComponents mainFactory.CoreComponentsHolder,
) {
	metrics.SaveStringMetric(statusCoreComponents.AppStatusHandler(), common.MetricNodeDisplayName, nr.configs.PreferencesConfig.Preferences.NodeDisplayName)
	metrics.SaveStringMetric(statusCoreComponents.AppStatusHandler(), common.MetricRedundancyLevel, fmt.Sprintf("%d", nr.configs.PreferencesConfig.Preferences.RedundancyLevel))
	metrics.SaveStringMetric(statusCoreComponents.AppStatusHandler(), common.MetricRedundancyIsMainActive, common.MetricValueNA)
	metrics.SaveStringMetric(statusCoreComponents.AppStatusHandler(), common.MetricRedundancyStepInReason, "")
	metrics.SaveStringMetric(statusCoreComponents.AppStatusHandler(), common.MetricChainId, coreComponents.ChainID())
	metrics.SaveUint64Metric(statusCoreComponents.AppStatusHandler(), common.MetricGasPerDataByte, coreComponents.EconomicsData().GasPerDataByte())
	metrics.SaveUint64Metric(statusCoreComponents.AppStatusHandler(), common.MetricMinGasPrice, coreComponents.EconomicsData().MinGasPrice())
	metrics.SaveUint64Metric(statusCoreComponents.AppStatusHandler(), common.MetricMinGasLimit, coreComponents.EconomicsData().MinGasLimit())
	metrics.SaveUint64Metric(statusCoreComponents.AppStatusHandler(), common.MetricExtraGasLimitGuardedTx, coreComponents.EconomicsData().ExtraGasLimitGuardedTx())
	metrics.SaveUint64Metric(statusCoreComponents.AppStatusHandler(), common.MetricExtraGasLimitRelayedTx, coreComponents.EconomicsData().MinGasLimit())
	metrics.SaveStringMetric(statusCoreComponents.AppStatusHandler(), common.MetricRewardsTopUpGradientPoint, coreComponents.EconomicsData().RewardsTopUpGradientPoint().String())
	metrics.SaveStringMetric(statusCoreComponents.AppStatusHandler(), common.MetricTopUpFactor, fmt.Sprintf("%g", coreComponents.EconomicsData().RewardsTopUpFactor()))
	metrics.SaveStringMetric(statusCoreComponents.AppStatusHandler(), common.MetricGasPriceModifier, fmt.Sprintf("%g", coreComponents.EconomicsData().GasPriceModifier()))
	metrics.SaveUint64Metric(statusCoreComponents.AppStatusHandler(), common.MetricMaxGasPerTransaction, coreComponents.EconomicsData().MaxGasLimitPerTx())
	if nr.configs.PreferencesConfig.Preferences.FullArchive {
		metrics.SaveStringMetric(statusCoreComponents.AppStatusHandler(), common.MetricPeerType, core.ObserverPeer.String())
		metrics.SaveStringMetric(statusCoreComponents.AppStatusHandler(), common.MetricPeerSubType, core.FullHistoryObserver.String())
	}
}

func (nr *nodeRunner) createMetrics(
	statusCoreComponents mainFactory.StatusCoreComponentsHolder,
	coreComponents mainFactory.CoreComponentsHolder,
	cryptoComponents mainFactory.CryptoComponentsHolder,
	bootstrapComponents mainFactory.BootstrapComponentsHolder,
) error {

	chainParameters, err := coreComponents.ChainParametersHandler().ChainParametersForEpoch(bootstrapComponents.EpochBootstrapParams().Epoch())
	if err != nil {
		return err
	}

	err = metrics.InitMetrics(
		statusCoreComponents.AppStatusHandler(),
		cryptoComponents.PublicKeyString(),
		bootstrapComponents.NodeType(),
		bootstrapComponents.ShardCoordinator(),
		coreComponents.GenesisNodesSetup(),
		nr.configs.FlagsConfig.Version,
		nr.configs.EconomicsConfig,
		chainParameters,
		coreComponents.MinTransactionVersion(),
	)

	if err != nil {
		return err
	}

	nr.setMetricsAtInit(statusCoreComponents, coreComponents)

	return nil
}

func (nr *nodeRunner) registerDataComponentsInHealthService(healthService HealthService, dataComponents mainFactory.DataComponentsHolder) {
	healthService.RegisterComponent(dataComponents.Datapool().Transactions())
	healthService.RegisterComponent(dataComponents.Datapool().UnsignedTransactions())
	healthService.RegisterComponent(dataComponents.Datapool().RewardTransactions())
}

// CreateManagedConsensusComponents is the managed consensus components factory
func (nr *nodeRunner) CreateManagedConsensusComponents(
	coreComponents mainFactory.CoreComponentsHolder,
	networkComponents mainFactory.NetworkComponentsHolder,
	cryptoComponents mainFactory.CryptoComponentsHolder,
	dataComponents mainFactory.DataComponentsHolder,
	stateComponents mainFactory.StateComponentsHolder,
	statusComponents mainFactory.StatusComponentsHolder,
	processComponents mainFactory.ProcessComponentsHolder,
	statusCoreComponents mainFactory.StatusCoreComponentsHolder,
) (mainFactory.ConsensusComponentsHandler, error) {
	if err := ValidateDRWAStartupMode(nr.configs); err != nil {
		return nil, err
	}
	scheduledProcessorArgs := spos.ScheduledProcessorWrapperArgs{
		SyncTimer:                coreComponents.SyncTimer(),
		Processor:                processComponents.BlockProcessor(),
		RoundTimeDurationHandler: coreComponents.RoundHandler(),
	}

	scheduledProcessor, err := spos.NewScheduledProcessorWrapper(scheduledProcessorArgs)
	if err != nil {
		return nil, err
	}

	startup := nr.configs.DRWAInitialProgrammeStartup
	consensusArgs := consensusComp.ConsensusComponentsFactoryArgs{
		DRWAOriginalStartup:   startup != nil && !startup.Persisted,
		Config:                *nr.configs.GeneralConfig,
		FlagsConfig:           *nr.configs.FlagsConfig,
		BootstrapRoundIndex:   nr.configs.FlagsConfig.BootstrapRoundIndex,
		CoreComponents:        coreComponents,
		NetworkComponents:     networkComponents,
		CryptoComponents:      cryptoComponents,
		DataComponents:        dataComponents,
		ProcessComponents:     processComponents,
		StateComponents:       stateComponents,
		StatusComponents:      statusComponents,
		StatusCoreComponents:  statusCoreComponents,
		ScheduledProcessor:    scheduledProcessor,
		IsInImportMode:        nr.configs.ImportDbConfig.IsImportDBMode,
		ShouldDisableWatchdog: nr.configs.FlagsConfig.DisableConsensusWatchdog,
	}

	consensusFactory, err := consensusComp.NewConsensusComponentsFactory(consensusArgs)
	if err != nil {
		return nil, fmt.Errorf("NewConsensusComponentsFactory failed: %w", err)
	}

	managedConsensusComponents, err := consensusComp.NewManagedConsensusComponents(consensusFactory)
	if err != nil {
		return nil, err
	}

	err = managedConsensusComponents.Create()
	if err != nil {
		return nil, err
	}
	return managedConsensusComponents, nil
}

// CreateManagedHeartbeatV2Components is the managed heartbeatV2 components factory
func (nr *nodeRunner) CreateManagedHeartbeatV2Components(
	bootstrapComponents mainFactory.BootstrapComponentsHolder,
	coreComponents mainFactory.CoreComponentsHolder,
	networkComponents mainFactory.NetworkComponentsHolder,
	cryptoComponents mainFactory.CryptoComponentsHolder,
	dataComponents mainFactory.DataComponentsHolder,
	processComponents mainFactory.ProcessComponentsHolder,
	statusCoreComponents mainFactory.StatusCoreComponentsHolder,
) (mainFactory.HeartbeatV2ComponentsHandler, error) {
	if err := ValidateDRWAStartupMode(nr.configs); err != nil {
		return nil, err
	}
	startup := nr.configs.DRWAInitialProgrammeStartup
	heartbeatV2Args := heartbeatComp.ArgHeartbeatV2ComponentsFactory{
		DRWAOriginalStartup:  startup != nil && !startup.Persisted,
		Config:               *nr.configs.GeneralConfig,
		Prefs:                *nr.configs.PreferencesConfig,
		BaseVersion:          nr.configs.FlagsConfig.BaseVersion,
		AppVersion:           nr.configs.FlagsConfig.Version,
		BootstrapComponents:  bootstrapComponents,
		CoreComponents:       coreComponents,
		DataComponents:       dataComponents,
		NetworkComponents:    networkComponents,
		CryptoComponents:     cryptoComponents,
		ProcessComponents:    processComponents,
		StatusCoreComponents: statusCoreComponents,
	}

	heartbeatV2ComponentsFactory, err := heartbeatComp.NewHeartbeatV2ComponentsFactory(heartbeatV2Args)
	if err != nil {
		return nil, fmt.Errorf("NewHeartbeatV2ComponentsFactory failed: %w", err)
	}

	managedHeartbeatV2Components, err := heartbeatComp.NewManagedHeartbeatV2Components(heartbeatV2ComponentsFactory)
	if err != nil {
		return nil, err
	}

	err = managedHeartbeatV2Components.Create()
	if err != nil {
		return nil, err
	}
	return managedHeartbeatV2Components, nil
}

func waitForSignal(
	sigs chan os.Signal,
	chanStopNodeProcess chan endProcess.ArgEndProcess,
	healthService closing.Closer,
	facade closing.Closer,
	httpServer shared.UpgradeableHttpServerHandler,
	currentNode *Node,
	goRoutinesNumberStart int,
	closingNodeStarted *atomic.Bool,
	closeComponentsDelay time.Duration,
	consensusComponentsCloser io.Closer,
	executionManagerCloser io.Closer,
) nextOperationForNode {
	var sig endProcess.ArgEndProcess
	reshuffled := false
	wrongConfig := false
	wrongConfigDescription := ""

	select {
	case <-sigs:
		log.Info("terminating at user's signal...")
	case sig = <-chanStopNodeProcess:
		log.Info("terminating at internal stop signal", "reason", sig.Reason, "description", sig.Description)
		if sig.Reason == common.ShuffledOut {
			reshuffled = true
		}
		if sig.Reason == common.WrongConfiguration {
			wrongConfig = true
			wrongConfigDescription = sig.Description
		}
	}

	chanCloseComponents := make(chan struct{})
	go func() {
		closeAllComponents(healthService, facade, httpServer, currentNode, chanCloseComponents, closingNodeStarted, closeComponentsDelay, consensusComponentsCloser, executionManagerCloser)
	}()

	select {
	case <-chanCloseComponents:
		log.Debug("Closed all components gracefully")
	case <-time.After(maxTimeToClose + closeComponentsDelay):
		log.Warn("force closing the node",
			"error", "closeAllComponents did not finish on time",
			"stack", goroutines.GetGoRoutines())

		return nextOperationShouldStop
	}

	if wrongConfig {
		// hang the node's process because it cannot continue with the current configuration and a restart doesn't
		// change this behaviour
		for {
			log.Error("wrong configuration. stopped the processing and left the node unclosed", "description", wrongConfigDescription)
			time.Sleep(1 * time.Minute)
		}
	}

	if reshuffled {
		log.Info("=============================" + SoftRestartMessage + "==================================")
		core.DumpGoRoutinesToLog(goRoutinesNumberStart, log)

		return nextOperationShouldRestart
	}

	return nextOperationShouldStop
}

func (nr *nodeRunner) logInformation(
	coreComponents mainFactory.CoreComponentsHolder,
	cryptoComponents mainFactory.CryptoComponentsHolder,
	bootstrapComponents mainFactory.BootstrapComponentsHolder,
) {
	log.Info("Bootstrap", "epoch", bootstrapComponents.EpochBootstrapParams().Epoch())
	if bootstrapComponents.EpochBootstrapParams().NodesConfig() != nil {
		log.Info("the epoch from nodesConfig is",
			"epoch", bootstrapComponents.EpochBootstrapParams().NodesConfig().GetCurrentEpoch())
	}

	var shardIdString = core.GetShardIDString(bootstrapComponents.ShardCoordinator().SelfId())
	logger.SetCorrelationShard(shardIdString)

	sessionInfoFileOutput := fmt.Sprintf("%s:%s\n%s:%s\n%s:%v\n%s:%s\n%s:%v\n",
		"PkBlockSign", cryptoComponents.PublicKeyString(),
		"ShardId", shardIdString,
		"TotalShards", bootstrapComponents.ShardCoordinator().NumberOfShards(),
		"AppVersion", nr.configs.FlagsConfig.Version,
		"GenesisTimeStamp", common.GetGenesisUnixTimestampFromStartTime(coreComponents.GenesisTime(), coreComponents.EnableEpochsHandler()),
	)

	sessionInfoFileOutput += "\nStarted with parameters:\n"
	sessionInfoFileOutput += nr.configs.FlagsConfig.SessionInfoFileOutput

	nr.logSessionInformation(nr.configs.FlagsConfig.WorkingDir, sessionInfoFileOutput, coreComponents)
}

func (nr *nodeRunner) getNodesFileName() (string, error) {
	flagsConfig := nr.configs.FlagsConfig
	configurationPaths := nr.configs.ConfigurationPathsHolder
	nodesFileName := configurationPaths.Nodes

	exportFolder := filepath.Join(flagsConfig.WorkingDir, nr.configs.GeneralConfig.Hardfork.ImportFolder)
	if nr.configs.GeneralConfig.Hardfork.AfterHardFork {
		exportFolderNodesSetupPath := filepath.Join(exportFolder, common.NodesSetupJsonFileName)
		if !core.FileExists(exportFolderNodesSetupPath) {
			return "", fmt.Errorf("cannot find %s in the export folder", common.NodesSetupJsonFileName)
		}

		nodesFileName = exportFolderNodesSetupPath
	}
	return nodesFileName, nil
}

// CreateManagedStatusComponents is the managed status components factory
func (nr *nodeRunner) CreateManagedStatusComponents(
	managedStatusCoreComponents mainFactory.StatusCoreComponentsHolder,
	managedCoreComponents mainFactory.CoreComponentsHolder,
	managedNetworkComponents mainFactory.NetworkComponentsHolder,
	managedBootstrapComponents mainFactory.BootstrapComponentsHolder,
	managedStateComponents mainFactory.StateComponentsHolder,
	nodesCoordinator nodesCoordinator.NodesCoordinator,
	isInImportMode bool,
	cryptoComponents mainFactory.CryptoComponentsHolder,
) (mainFactory.StatusComponentsHandler, error) {
	if err := ValidateDRWAStartupMode(nr.configs); err != nil {
		return nil, err
	}
	startup := nr.configs.DRWAInitialProgrammeStartup
	statArgs := statusComp.StatusComponentsFactoryArgs{
		DeferSoftwareVersionCheck: startup != nil && !startup.Persisted,
		Config:                    *nr.configs.GeneralConfig,
		ExternalConfig:            *nr.configs.ExternalConfig,
		EconomicsConfig:           *nr.configs.EconomicsConfig,
		ShardCoordinator:          managedBootstrapComponents.ShardCoordinator(),
		NodesCoordinator:          nodesCoordinator,
		EpochStartNotifier:        managedCoreComponents.EpochStartNotifierWithConfirm(),
		CoreComponents:            managedCoreComponents,
		NetworkComponents:         managedNetworkComponents,
		StateComponents:           managedStateComponents,
		IsInImportMode:            isInImportMode,
		StatusCoreComponents:      managedStatusCoreComponents,
		CryptoComponents:          cryptoComponents,
	}

	statusComponentsFactory, err := statusComp.NewStatusComponentsFactory(statArgs)
	if err != nil {
		return nil, fmt.Errorf("NewStatusComponentsFactory failed: %w", err)
	}

	managedStatusComponents, err := statusComp.NewManagedStatusComponents(statusComponentsFactory)
	if err != nil {
		return nil, err
	}
	err = managedStatusComponents.Create()
	if err != nil {
		return nil, err
	}
	return managedStatusComponents, nil
}

func (nr *nodeRunner) logSessionInformation(
	workingDir string,
	sessionInfoFileOutput string,
	coreComponents mainFactory.CoreComponentsHolder,
) {
	statsFolder := filepath.Join(workingDir, common.DefaultStatsPath)
	configurationPaths := nr.configs.ConfigurationPathsHolder
	copyConfigToStatsFolder(
		statsFolder,
		configurationPaths.GasScheduleDirectoryName,
		[]string{
			configurationPaths.ApiRoutes,
			configurationPaths.MainConfig,
			configurationPaths.Economics,
			configurationPaths.Epoch,
			configurationPaths.RoundActivation,
			configurationPaths.External,
			configurationPaths.Genesis,
			configurationPaths.SmartContracts,
			configurationPaths.Nodes,
			configurationPaths.MainP2p,
			configurationPaths.FullArchiveP2p,
			configurationPaths.Preferences,
			configurationPaths.Ratings,
			configurationPaths.SystemSC,
		})

	statsFile := filepath.Join(statsFolder, "session.info")
	err := os.WriteFile(statsFile, []byte(sessionInfoFileOutput), core.FileModeReadWrite)
	log.LogIfError(err)

	computedRatingsDataStr := createStringFromRatingsData(coreComponents.RatingsData())
	log.Debug("rating data", "rating", computedRatingsDataStr)
}

// CreateManagedProcessComponents is the managed process components factory
func (nr *nodeRunner) CreateManagedProcessComponents(
	coreComponents mainFactory.CoreComponentsHolder,
	cryptoComponents mainFactory.CryptoComponentsHolder,
	networkComponents mainFactory.NetworkComponentsHolder,
	bootstrapComponents mainFactory.BootstrapComponentsHolder,
	stateComponents mainFactory.StateComponentsHolder,
	dataComponents mainFactory.DataComponentsHolder,
	statusComponents mainFactory.StatusComponentsHolder,
	statusCoreComponents mainFactory.StatusCoreComponentsHolder,
	gasScheduleNotifier core.GasScheduleNotifier,
	nodesCoordinator nodesCoordinator.NodesCoordinator,
) (mainFactory.ProcessComponentsHandler, error) {
	configs := nr.configs
	if err := ValidateDRWAStartupMode(configs); err != nil {
		return nil, err
	}
	initialProgrammes, startup, drwaCandidate, err := loadManagedInitialProgrammeData(configs, coreComponents)
	if err != nil {
		return nil, err
	}
	var initialProgrammeLimits *drwa.InitialProgrammeLimits
	if startup != nil {
		initialProgrammeLimits = &startup.Limits
	}
	configurationPaths := nr.configs.ConfigurationPathsHolder
	importStartHandler, err := trigger.NewImportStartHandler(filepath.Join(configs.FlagsConfig.DbDir, common.DefaultDBPath), configs.FlagsConfig.Version)
	if err != nil {
		return nil, err
	}

	totalSupply, ok := big.NewInt(0).SetString(configs.EconomicsConfig.GlobalSettings.GenesisTotalSupply, 10)
	if !ok {
		return nil, fmt.Errorf("can not parse total suply from economics.toml, %s is not a valid value",
			configs.EconomicsConfig.GlobalSettings.GenesisTotalSupply)
	}

	mintingSenderAddress := configs.EconomicsConfig.GlobalSettings.GenesisMintingSenderAddress

	args := genesis.AccountsParserArgs{
		GenesisFilePath: configurationPaths.Genesis,
		EntireSupply:    totalSupply,
		MinterAddress:   mintingSenderAddress,
		PubkeyConverter: coreComponents.AddressPubKeyConverter(),
		KeyGenerator:    cryptoComponents.TxSignKeyGen(),
		Hasher:          coreComponents.Hasher(),
		Marshalizer:     coreComponents.InternalMarshalizer(),
	}

	accountsParser, err := parsing.NewAccountsParser(args)
	if err != nil {
		return nil, err
	}

	smartContractParser, err := parsing.NewSmartContractsParser(
		configurationPaths.SmartContracts,
		coreComponents.AddressPubKeyConverter(),
		cryptoComponents.TxSignKeyGen(),
	)
	if err != nil {
		return nil, err
	}

	historyRepoFactoryArgs := &dbLookupFactory.ArgsHistoryRepositoryFactory{
		SelfShardID:              bootstrapComponents.ShardCoordinator().SelfId(),
		Config:                   configs.GeneralConfig.DbLookupExtensions,
		Hasher:                   coreComponents.Hasher(),
		Marshalizer:              coreComponents.InternalMarshalizer(),
		Store:                    dataComponents.StorageService(),
		Uint64ByteSliceConverter: coreComponents.Uint64ByteSliceConverter(),
		DataPool:                 dataComponents.Datapool(),
	}
	historyRepositoryFactory, err := dbLookupFactory.NewHistoryRepositoryFactory(historyRepoFactoryArgs)
	if err != nil {
		return nil, err
	}

	whiteListCache, err := storageunit.NewCache(storageFactory.GetCacherFromConfig(configs.GeneralConfig.WhiteListPool))
	if err != nil {
		return nil, err
	}
	roundDuration := time.Duration(coreComponents.GenesisNodesSetup().GetRoundDuration()) * time.Millisecond
	whiteListRequest, err := interceptors.NewWhiteListDataVerifier(whiteListCache, interceptors.WhiteListRequestTTL(roundDuration))
	if err != nil {
		return nil, err
	}

	whiteListerVerifiedTxs, err := createWhiteListerVerifiedTxs(configs.GeneralConfig)
	if err != nil {
		return nil, err
	}

	historyRepository, err := historyRepositoryFactory.Create()
	if err != nil {
		return nil, err
	}

	log.Trace("creating time cache for requested items components")
	// TODO consider lowering this (perhaps to 1 second) and use a common const
	requestedItemsHandler := cache.NewTimeCache(roundDuration)

	txExecutionOrderHandler := ordering.NewOrderedCollection()

	processArgs := processComp.ProcessComponentsFactoryArgs{
		DRWAConfigurationOverlay:      configurationPaths.DRWA,
		DRWAEffectiveConfigs:          configs,
		DRWAInitialProgrammes:         drwa.CloneInitialProgrammeEvidence(initialProgrammes),
		DRWAInitialProgrammeLimits:    initialProgrammeLimits,
		DRWAInitialProgrammeStartup:   startup,
		DRWAInitialProgrammeCompanion: configs.DRWAInitialProgrammeCompanion,
		DRWAOriginalExecutedRelease:   nr.drwaOriginal.verifyExecutedRelease,
		D16QualificationTransport:     nr.d16Transport,
		DRWAResolvedConfiguration:     drwaCandidate,
		DRWAC7Sources:                 nr.drwaC7Sources,
		DRWAPrivateProducerInputs:     nr.drwaPrivateProducerInputs.Clone(),
		DRWAEmergencyRouteSelection:   drwa.CloneEmergencyRouteSelection(nr.drwaEmergencyRoute),

		Config:                  *configs.GeneralConfig,
		EpochConfig:             *configs.EpochConfig,
		RoundConfig:             *configs.RoundConfig,
		PrefConfigs:             *configs.PreferencesConfig,
		ImportDBConfig:          *configs.ImportDbConfig,
		EconomicsConfig:         *configs.EconomicsConfig,
		AccountsParser:          accountsParser,
		SmartContractParser:     smartContractParser,
		GasSchedule:             gasScheduleNotifier,
		NodesCoordinator:        nodesCoordinator,
		Data:                    dataComponents,
		CoreData:                coreComponents,
		Crypto:                  cryptoComponents,
		State:                   stateComponents,
		Network:                 networkComponents,
		BootstrapComponents:     bootstrapComponents,
		StatusComponents:        statusComponents,
		StatusCoreComponents:    statusCoreComponents,
		RequestedItemsHandler:   requestedItemsHandler,
		WhiteListHandler:        whiteListRequest,
		WhiteListerVerifiedTxs:  whiteListerVerifiedTxs,
		MaxRating:               configs.RatingsConfig.General.MaxRating,
		SystemSCConfig:          configs.SystemSCConfig,
		ImportStartHandler:      importStartHandler,
		HistoryRepo:             historyRepository,
		FlagsConfig:             *configs.FlagsConfig,
		TxExecutionOrderHandler: txExecutionOrderHandler,
	}
	processComponentsFactory, err := processComp.NewProcessComponentsFactory(processArgs)
	if err != nil {
		return nil, fmt.Errorf("NewProcessComponentsFactory failed: %w", err)
	}

	managedProcessComponents, err := processComp.NewManagedProcessComponents(processComponentsFactory)
	if err != nil {
		return nil, err
	}

	err = managedProcessComponents.Create()
	if err != nil {
		return nil, err
	}

	return managedProcessComponents, nil
}

// CreateManagedDataComponents is the managed data components factory
func (nr *nodeRunner) CreateManagedDataComponents(
	statusCoreComponents mainFactory.StatusCoreComponentsHolder,
	coreComponents mainFactory.CoreComponentsHolder,
	bootstrapComponents mainFactory.BootstrapComponentsHolder,
	crypto mainFactory.CryptoComponentsHolder,
) (mainFactory.DataComponentsHandler, error) {
	configs := nr.configs
	if err := ValidateDRWAStartupMode(configs); err != nil {
		return nil, err
	}
	storerEpoch := bootstrapComponents.EpochBootstrapParams().Epoch()
	if !configs.GeneralConfig.StoragePruning.Enabled {
		// TODO: refactor this as when the pruning storer is disabled, the default directory path is Epoch_0
		// and it should be Epoch_ALL or something similar
		storerEpoch = 0
	}

	dataArgs := dataComp.DataComponentsFactoryArgs{
		Config:                        *configs.GeneralConfig,
		PrefsConfig:                   configs.PreferencesConfig.Preferences,
		ShardCoordinator:              bootstrapComponents.ShardCoordinator(),
		Core:                          coreComponents,
		StatusCore:                    statusCoreComponents,
		Crypto:                        crypto,
		CurrentEpoch:                  storerEpoch,
		CreateTrieEpochRootHashStorer: configs.ImportDbConfig.ImportDbSaveTrieEpochRootHash,
		FlagsConfigs:                  *configs.FlagsConfig,
		NodeProcessingMode:            common.GetNodeProcessingMode(nr.configs.ImportDbConfig),
		RetainDRWAReplayHistory:       configs.DRWAInitialProgrammeStartup != nil,
	}

	dataComponentsFactory, err := dataComp.NewDataComponentsFactory(dataArgs)
	if err != nil {
		return nil, fmt.Errorf("NewDataComponentsFactory failed: %w", err)
	}
	managedDataComponents, err := dataComp.NewManagedDataComponents(dataComponentsFactory)
	if err != nil {
		return nil, err
	}
	err = managedDataComponents.Create()
	if err != nil {
		return nil, err
	}

	statusMetricsStorer, err := managedDataComponents.StorageService().GetStorer(dataRetriever.StatusMetricsUnit)
	if err != nil {
		return nil, err
	}

	err = statusCoreComponents.PersistentStatusHandler().SetStorage(statusMetricsStorer)

	if err != nil {
		return nil, err
	}

	return managedDataComponents, nil
}

// CreateManagedStateComponents is the managed state components factory
func (nr *nodeRunner) CreateManagedStateComponents(
	coreComponents mainFactory.CoreComponentsHolder,
	dataComponents mainFactory.DataComponentsHandler,
	statusCoreComponents mainFactory.StatusCoreComponentsHolder,
) (mainFactory.StateComponentsHandler, error) {
	if err := ValidateDRWAStartupMode(nr.configs); err != nil {
		return nil, err
	}
	stateArgs := stateComp.StateComponentsFactoryArgs{
		Config:                   *nr.configs.GeneralConfig,
		Core:                     coreComponents,
		StatusCore:               statusCoreComponents,
		StorageService:           dataComponents.StorageService(),
		ProcessingMode:           common.GetNodeProcessingMode(nr.configs.ImportDbConfig),
		ShouldSerializeSnapshots: nr.configs.FlagsConfig.SerializeSnapshots,
		ChainHandler:             dataComponents.Blockchain(),
	}

	stateComponentsFactory, err := stateComp.NewStateComponentsFactory(stateArgs)
	if err != nil {
		return nil, fmt.Errorf("NewStateComponentsFactory failed: %w", err)
	}

	managedStateComponents, err := stateComp.NewManagedStateComponents(stateComponentsFactory)
	if err != nil {
		return nil, err
	}

	err = managedStateComponents.Create()
	if err != nil {
		return nil, err
	}
	return managedStateComponents, nil
}

// CreateManagedBootstrapComponents is the managed bootstrap components factory
func (nr *nodeRunner) CreateManagedBootstrapComponents(
	statusCoreComponents mainFactory.StatusCoreComponentsHolder,
	coreComponents mainFactory.CoreComponentsHolder,
	cryptoComponents mainFactory.CryptoComponentsHolder,
	networkComponents mainFactory.NetworkComponentsHolder,
) (mainFactory.BootstrapComponentsHandler, error) {
	if err := ValidateDRWAStartupMode(nr.configs); err != nil {
		return nil, err
	}
	bootstrapComponentsFactoryArgs := bootstrapComp.BootstrapComponentsFactoryArgs{
		DRWAConfigured:       nr.configs.DRWAInitialProgrammeStartup != nil,
		Config:               *nr.configs.GeneralConfig,
		PrefConfig:           *nr.configs.PreferencesConfig,
		ImportDbConfig:       *nr.configs.ImportDbConfig,
		FlagsConfig:          *nr.configs.FlagsConfig,
		WorkingDir:           nr.configs.FlagsConfig.DbDir,
		CoreComponents:       coreComponents,
		CryptoComponents:     cryptoComponents,
		NetworkComponents:    networkComponents,
		StatusCoreComponents: statusCoreComponents,
	}

	bootstrapComponentsFactory, err := bootstrapComp.NewBootstrapComponentsFactory(bootstrapComponentsFactoryArgs)
	if err != nil {
		return nil, fmt.Errorf("NewBootstrapComponentsFactory failed: %w", err)
	}

	managedBootstrapComponents, err := bootstrapComp.NewManagedBootstrapComponents(bootstrapComponentsFactory)
	if err != nil {
		return nil, err
	}

	err = managedBootstrapComponents.Create()
	if err != nil {
		return nil, err
	}

	return managedBootstrapComponents, nil
}

// CreateManagedNetworkComponents is the managed network components factory
func (nr *nodeRunner) CreateManagedNetworkComponents(
	coreComponents mainFactory.CoreComponentsHolder,
	statusCoreComponents mainFactory.StatusCoreComponentsHolder,
	cryptoComponents mainFactory.CryptoComponentsHolder,
) (mainFactory.NetworkComponentsHandler, error) {
	if err := ValidateDRWAStartupMode(nr.configs); err != nil {
		return nil, err
	}
	startup := nr.configs.DRWAInitialProgrammeStartup
	networkComponentsFactoryArgs := networkComp.NetworkComponentsFactoryArgs{
		DRWAOriginalStartup:   startup != nil && !startup.Persisted,
		MainP2pConfig:         *nr.configs.MainP2pConfig,
		FullArchiveP2pConfig:  *nr.configs.FullArchiveP2pConfig,
		MainConfig:            *nr.configs.GeneralConfig,
		RatingsConfig:         *nr.configs.RatingsConfig,
		StatusHandler:         statusCoreComponents.AppStatusHandler(),
		CoreComponents:        coreComponents,
		PreferredPeersSlices:  nr.configs.PreferencesConfig.Preferences.PreferredConnections,
		BootstrapWaitTime:     common.TimeToWaitForP2PBootstrap,
		NodeOperationMode:     common.NormalOperation,
		ConnectionWatcherType: nr.configs.PreferencesConfig.Preferences.ConnectionWatcherType,
		CryptoComponents:      cryptoComponents,
	}
	if nr.configs.ImportDbConfig.IsImportDBMode {
		networkComponentsFactoryArgs.BootstrapWaitTime = 0
	}
	if nr.configs.PreferencesConfig.Preferences.FullArchive {
		networkComponentsFactoryArgs.NodeOperationMode = common.FullArchiveMode
	}

	networkComponentsFactory, err := networkComp.NewNetworkComponentsFactory(networkComponentsFactoryArgs)
	if err != nil {
		return nil, fmt.Errorf("NewNetworkComponentsFactory failed: %w", err)
	}

	managedNetworkComponents, err := networkComp.NewManagedNetworkComponents(networkComponentsFactory)
	if err != nil {
		return nil, err
	}
	err = managedNetworkComponents.Create()
	if err != nil {
		return nil, err
	}
	return managedNetworkComponents, nil
}

// CreateManagedCoreComponents is the managed core components factory
func (nr *nodeRunner) CreateManagedCoreComponents(
	chanStopNodeProcess chan endProcess.ArgEndProcess,
) (mainFactory.CoreComponentsHandler, error) {
	if err := ValidateDRWAStartupMode(nr.configs); err != nil {
		return nil, err
	}
	coreArgs := coreComp.CoreComponentsFactoryArgs{
		Config:                *nr.configs.GeneralConfig,
		ConfigPathsHolder:     *nr.configs.ConfigurationPathsHolder,
		EpochConfig:           *nr.configs.EpochConfig,
		RoundConfig:           *nr.configs.RoundConfig,
		ImportDbConfig:        *nr.configs.ImportDbConfig,
		RatingsConfig:         *nr.configs.RatingsConfig,
		EconomicsConfig:       *nr.configs.EconomicsConfig,
		NodesConfig:           *nr.configs.NodesConfig,
		WorkingDirectory:      nr.configs.FlagsConfig.DbDir,
		ChanStopNodeProcess:   chanStopNodeProcess,
		PrintPrettifiedHeader: nr.configs.FlagsConfig.PrintPrettifiedHeader,
	}

	coreComponentsFactory, err := coreComp.NewCoreComponentsFactory(coreArgs)
	if err != nil {
		return nil, fmt.Errorf("NewCoreComponentsFactory failed: %w", err)
	}

	managedCoreComponents, err := coreComp.NewManagedCoreComponents(coreComponentsFactory)
	if err != nil {
		return nil, err
	}

	err = managedCoreComponents.Create()
	if err != nil {
		return nil, err
	}

	return managedCoreComponents, nil
}

// CreateManagedStatusCoreComponents is the managed status core components factory
func (nr *nodeRunner) CreateManagedStatusCoreComponents(
	coreComponents mainFactory.CoreComponentsHolder,
) (mainFactory.StatusCoreComponentsHandler, error) {
	if err := ValidateDRWAStartupMode(nr.configs); err != nil {
		return nil, err
	}
	args := statusCore.StatusCoreComponentsFactoryArgs{
		Config:                     *nr.configs.GeneralConfig,
		EpochConfig:                *nr.configs.EpochConfig,
		RoundConfig:                *nr.configs.RoundConfig,
		RatingsConfig:              *nr.configs.RatingsConfig,
		EconomicsConfig:            *nr.configs.EconomicsConfig,
		SystemSmartContractsConfig: *nr.configs.SystemSCConfig,
		CoreComp:                   coreComponents,
	}

	statusCoreComponentsFactory, err := statusCore.NewStatusCoreComponentsFactory(args)
	if err != nil {
		return nil, err
	}
	managedStatusCoreComponents, err := statusCore.NewManagedStatusCoreComponents(statusCoreComponentsFactory)
	if err != nil {
		return nil, err
	}

	err = managedStatusCoreComponents.Create()
	if err != nil {
		return nil, err
	}

	return managedStatusCoreComponents, nil
}

// CreateManagedCryptoComponents is the managed crypto components factory
func (nr *nodeRunner) CreateManagedCryptoComponents(
	coreComponents mainFactory.CoreComponentsHolder,
) (mainFactory.CryptoComponentsHandler, error) {
	configs := nr.configs
	if err := ValidateDRWAStartupMode(configs); err != nil {
		return nil, err
	}
	validatorKeyPemFileName := configs.ConfigurationPathsHolder.ValidatorKey
	allValidatorKeysPemFileName := configs.ConfigurationPathsHolder.AllValidatorKeys
	cryptoComponentsHandlerArgs := cryptoComp.CryptoComponentsFactoryArgs{
		ValidatorKeyPemFileName:              validatorKeyPemFileName,
		AllValidatorKeysPemFileName:          allValidatorKeysPemFileName,
		SkIndex:                              configs.FlagsConfig.ValidatorKeyIndex,
		Config:                               *configs.GeneralConfig,
		PrefsConfig:                          *configs.PreferencesConfig,
		CoreComponentsHolder:                 coreComponents,
		ActivateBLSPubKeyMessageVerification: configs.SystemSCConfig.StakingSystemSCConfig.ActivateBLSPubKeyMessageVerification,
		KeyLoader:                            core.NewKeyLoader(),
		ImportModeNoSigCheck:                 configs.ImportDbConfig.ImportDbNoSigCheckFlag,
		IsInImportMode:                       configs.ImportDbConfig.IsImportDBMode,
		EnableEpochs:                         configs.EpochConfig.EnableEpochs,
		P2pKeyPemFileName:                    configs.ConfigurationPathsHolder.P2pKey,
	}

	cryptoComponentsFactory, err := cryptoComp.NewCryptoComponentsFactory(cryptoComponentsHandlerArgs)
	if err != nil {
		return nil, fmt.Errorf("NewCryptoComponentsFactory failed: %w", err)
	}

	managedCryptoComponents, err := cryptoComp.NewManagedCryptoComponents(cryptoComponentsFactory)
	if err != nil {
		return nil, err
	}

	err = managedCryptoComponents.Create()
	if err != nil {
		return nil, err
	}

	return managedCryptoComponents, nil
}

func closeAllComponents(
	healthService io.Closer,
	facade mainFactory.Closer,
	httpServer shared.UpgradeableHttpServerHandler,
	node *Node,
	chanCloseComponents chan struct{},
	closingNodeStarted *atomic.Bool,
	closeComponentsDelay time.Duration,
	consensusComponentsCloser io.Closer,
	executionManagerCloser io.Closer,
) {
	closingNodeStarted.Store(true)
	// stop pruning, but wait a bit before closing the components to let the node finish processing the current block
	time.Sleep(closeComponentsDelay)

	log.Debug("stopping consensus...")
	log.LogIfError(consensusComponentsCloser.Close())

	log.Debug("stopping async execution...")
	log.LogIfError(executionManagerCloser.Close())

	log.Debug("closing health service...")
	err := healthService.Close()
	log.LogIfError(err)

	log.Debug("closing http server")
	log.LogIfError(httpServer.Close())

	log.Debug("closing facade")
	log.LogIfError(facade.Close())

	log.Debug("closing node")
	log.LogIfError(node.Close())

	chanCloseComponents <- struct{}{}
}

func createStringFromRatingsData(ratingsData process.RatingsInfoHandler) string {
	metaChainStepHandler := ratingsData.MetaChainRatingsStepHandler()
	shardChainHandler := ratingsData.ShardChainRatingsStepHandler()
	computedRatingsDataStr := fmt.Sprintf(
		"meta:\n"+
			"ProposerIncrease=%v\n"+
			"ProposerDecrease=%v\n"+
			"ValidatorIncrease=%v\n"+
			"ValidatorDecrease=%v\n\n"+
			"shard:\n"+
			"ProposerIncrease=%v\n"+
			"ProposerDecrease=%v\n"+
			"ValidatorIncrease=%v\n"+
			"ValidatorDecrease=%v",
		metaChainStepHandler.ProposerIncreaseRatingStep(),
		metaChainStepHandler.ProposerDecreaseRatingStep(),
		metaChainStepHandler.ValidatorIncreaseRatingStep(),
		metaChainStepHandler.ValidatorDecreaseRatingStep(),
		shardChainHandler.ProposerIncreaseRatingStep(),
		shardChainHandler.ProposerDecreaseRatingStep(),
		shardChainHandler.ValidatorIncreaseRatingStep(),
		shardChainHandler.ValidatorDecreaseRatingStep(),
	)
	return computedRatingsDataStr
}

func cleanupStorageIfNecessary(workingDir string, cleanupStorage bool) error {
	if !cleanupStorage {
		return nil
	}

	dbPath := filepath.Join(
		workingDir,
		common.DefaultDBPath)
	log.Trace("cleaning storage", "path", dbPath)

	return os.RemoveAll(dbPath)
}

func copyConfigToStatsFolder(statsFolder string, gasScheduleDirectory string, configs []string) {
	err := os.MkdirAll(statsFolder, os.ModePerm)
	log.LogIfError(err)

	newGasScheduleDirectory := path.Join(statsFolder, filepath.Base(gasScheduleDirectory))
	err = copyDirectory(gasScheduleDirectory, newGasScheduleDirectory)
	log.LogIfError(err)

	for _, configFile := range configs {
		copySingleFile(statsFolder, configFile)
	}
}

func copyDirectory(source string, destination string) error {
	fileDescriptors, err := os.ReadDir(source)
	if err != nil {
		return err
	}

	sourceInfo, err := os.Stat(source)
	if err != nil {
		return err
	}

	err = os.MkdirAll(destination, sourceInfo.Mode())
	if err != nil {
		return err
	}

	for _, fd := range fileDescriptors {
		srcFilePath := path.Join(source, fd.Name())
		if fd.IsDir() {
			dstFilePath := path.Join(destination, filepath.Base(srcFilePath))
			err = copyDirectory(srcFilePath, dstFilePath)
			log.LogIfError(err)
		} else {
			copySingleFile(destination, srcFilePath)
		}
	}
	return nil
}

func copySingleFile(destinationDirectory string, sourceFile string) {
	fileName := filepath.Base(sourceFile)

	source, err := core.OpenFile(sourceFile)
	if err != nil {
		return
	}
	defer func() {
		err = source.Close()
		if err != nil {
			log.Warn("copySingleFile", "Could not close file", source.Name(), "error", err.Error())
		}
	}()

	destPath := filepath.Join(destinationDirectory, fileName)
	destination, err := os.Create(destPath)
	if err != nil {
		return
	}
	defer func() {
		err = destination.Close()
		if err != nil {
			log.Warn("copySingleFile", "Could not close file", source.Name(), "error", err.Error())
		}
	}()

	_, err = io.Copy(destination, source)
	if err != nil {
		log.Warn("copySingleFile", "Could not copy file", source.Name(), "error", err.Error())
	}
}

func indexValidatorsListIfNeeded(
	shardID uint32,
	outportHandler outport.OutportHandler,
	coordinator nodesCoordinator.NodesCoordinator,
	epoch uint32,
) {
	if !outportHandler.HasDrivers() {
		return
	}

	validatorsPubKeys, err := coordinator.GetAllEligibleValidatorsPublicKeys(epoch)
	if err != nil {
		log.Warn("GetAllEligibleValidatorPublicKeys for epoch 0 failed", "error", err)
	}

	if len(validatorsPubKeys) > 0 {
		outportHandler.SaveValidatorsPubKeys(&outportCore.ValidatorsPubKeys{
			ShardID:                shardID,
			ShardValidatorsPubKeys: outportCore.ConvertPubKeys(validatorsPubKeys),
			Epoch:                  epoch,
		})
	}
}

func enableGopsIfNeeded(gopsEnabled bool) {
	if gopsEnabled {
		if err := agent.Listen(agent.Options{}); err != nil {
			log.Error("failure to init gops", "error", err.Error())
		}
	}

	log.Trace("gops", "enabled", gopsEnabled)
}

func createWhiteListerVerifiedTxs(generalConfig *config.Config) (process.WhiteListHandler, error) {
	whiteListCacheVerified, err := storageunit.NewCache(storageFactory.GetCacherFromConfig(generalConfig.WhiteListerVerifiedTxs))
	if err != nil {
		return nil, err
	}
	// the entries only record that a transaction's signatures were already verified, which does not become stale
	return interceptors.NewWhiteListDataVerifier(whiteListCacheVerified, 0)
}

func loadManagedInitialProgrammeData(configs *config.Configs, coreComponents mainFactory.CoreComponentsHolder) (
	[]drwa.InitialProgrammeEvidence, *config.DRWAInitialProgrammeStartup, *coreComp.DRWAConfigurationCandidate, error) {
	inputs := configs.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs
	startup := configs.DRWAInitialProgrammeStartup.Clone()
	if len(inputs) == 0 && startup == nil {
		return nil, nil, nil, nil
	}
	if startup == nil || startup.Limits.Validate() != nil ||
		(!startup.Persisted && (len(inputs) == 0 || len(inputs) > startup.Limits.Files)) ||
		(startup.Persisted && len(inputs) != 0) {
		return nil, nil, nil, drwa.ErrInitialProgrammeLimits
	}
	if err := drwa.ValidateInitialProgrammeMinimum(startup.Minimum); err != nil {
		return nil, nil, nil, err
	}
	if configs.ConfigurationPathsHolder == nil || configs.ConfigurationPathsHolder.DRWA == "" ||
		configs.GeneralConfig.GeneralSettings.DRWADeploymentIdentity == nil || startup.OriginalDatabasePath == "" {
		return nil, nil, nil, drwa.ErrDeploymentIdentity
	}
	if check.IfNil(coreComponents) {
		return nil, nil, nil, ErrNilCoreComponents
	}
	marshaller, hasher := coreComponents.InternalMarshalizer(), coreComponents.Hasher()
	if check.IfNil(marshaller) {
		return nil, nil, nil, core.ErrNilMarshalizer
	}
	if check.IfNil(hasher) {
		return nil, nil, nil, core.ErrNilHasher
	}
	candidate, err := coreComp.NewDRWAConfigurationCandidateFromPinnedOverlay(configs, configs.ConfigurationPathsHolder.DRWA,
		startup.OverlaySHA256, startup.OverlayMaxBytes, coreComp.DRWAConfigurationSupport{ProcessorV1: false, RelayedV3: true})
	if err != nil {
		return nil, nil, nil, err
	}
	if startup.Persisted {
		return nil, startup, candidate, nil
	}
	programmes, err := loadInitialProgrammeData(inputs, &startup.Limits, marshaller, hasher)
	if err != nil {
		return nil, nil, nil, err
	}
	return programmes, startup, candidate, nil
}

// The explicit loader decodes DATA and does not authorize an appointment.
func loadInitialProgrammeData(inputs []config.DRWAInitialProgrammeInput, limits *drwa.InitialProgrammeLimits, marshaller marshal.Marshalizer, hasher hashing.Hasher) ([]drwa.InitialProgrammeEvidence, error) {
	return parsing.LoadDRWAInitialProgrammeInputs(inputs, limits, marshaller, hasher)
}

// observeD16PostStartup uses the chain owner's existing atomic final and last
// executed tuples. This is a qualification observation, not a finality or
// readiness decision. The two tuples are reported independently.
func (nr *nodeRunner) observeD16PostStartup(emit func(d16qualification.Observation), at time.Time, chain interface {
	GetFinalBlockInfo() (uint64, []byte, []byte)
	GetLastExecutedBlockInfo() (uint64, []byte, []byte)
}, retention *d16qualification.RetainedACKEvidence) {
	if binding, ok := d16qualification.NativeBinding(nr.configs.DRWAInitialProgrammeStartup, nr.configs.FlagsConfig.WorkingDir); ok {
		nonce, hash, root := chain.GetFinalBlockInfo()
		final := d16qualification.ChainTuple{Nonce: nonce, Hash: hash, Root: root}
		nonce, hash, root = chain.GetLastExecutedBlockInfo()
		executed := d16qualification.ChainTuple{Nonce: nonce, Hash: hash, Root: root}
		o := d16qualification.PostStartup(binding, at, final, executed)
		if retention != nil {
			o.RetentionSnapshotSHA256 = retention.Snapshot
			o.ClassScopes = append(o.ClassScopes, retention.Scope)
		}
		emit(o)
	}
}
