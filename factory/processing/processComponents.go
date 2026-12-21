package processing

import (
	"context"
	"errors"
	"fmt"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"math/big"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/core/partitioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/alteredAccount"
	dataBlock "github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmcommonBuiltInFunctions "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"

	"github.com/multiversx/mx-chain-go/process/asyncExecution"
	headersCache "github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionManager"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionTrack"

	nodeFactory "github.com/multiversx/mx-chain-go/cmd/node/factory"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/errChan"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/consensus"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/factory/containers"
	"github.com/multiversx/mx-chain-go/dataRetriever/factory/epochProviders"
	requesterscontainer "github.com/multiversx/mx-chain-go/dataRetriever/factory/requestersContainer"
	"github.com/multiversx/mx-chain-go/dataRetriever/factory/resolverscontainer"
	disabledResolversContainer "github.com/multiversx/mx-chain-go/dataRetriever/factory/resolverscontainer/disabled"
	storagerequesterscontainer "github.com/multiversx/mx-chain-go/dataRetriever/factory/storageRequestersContainer"
	"github.com/multiversx/mx-chain-go/dataRetriever/requestHandlers"
	"github.com/multiversx/mx-chain-go/dblookupext"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/epochStart/metachain"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/epochStart/shardchain"
	errorsMx "github.com/multiversx/mx-chain-go/errors"
	"github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/factory/disabled"
	"github.com/multiversx/mx-chain-go/fallback"
	"github.com/multiversx/mx-chain-go/genesis"
	"github.com/multiversx/mx-chain-go/genesis/checking"
	processGenesis "github.com/multiversx/mx-chain-go/genesis/process"
	"github.com/multiversx/mx-chain-go/p2p"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/process/block/cutoff"
	"github.com/multiversx/mx-chain-go/process/block/pendingMb"
	"github.com/multiversx/mx-chain-go/process/block/poolsCleaner"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/block/processedMb"
	"github.com/multiversx/mx-chain-go/process/factory/interceptorscontainer"
	"github.com/multiversx/mx-chain-go/process/headerCheck"
	"github.com/multiversx/mx-chain-go/process/heartbeat/validator"
	interceptorFactory "github.com/multiversx/mx-chain-go/process/interceptors/factory"
	"github.com/multiversx/mx-chain-go/process/peer"
	"github.com/multiversx/mx-chain-go/process/receipts"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/sync"
	"github.com/multiversx/mx-chain-go/process/track"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/process/transactionLog"
	"github.com/multiversx/mx-chain-go/process/txsSender"
	"github.com/multiversx/mx-chain-go/redundancy"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/sharding/networksharding"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/state/parsers"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/cache"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/update"
	updateDisabled "github.com/multiversx/mx-chain-go/update/disabled"
	updateFactory "github.com/multiversx/mx-chain-go/update/factory"
	"github.com/multiversx/mx-chain-go/update/trigger"
	"github.com/multiversx/mx-chain-go/vm"
)

// timeSpanForBadHeaders is the expiry time for an added block header hash; it is a wall-clock
// network-healing window (fetch retries, partition heal), intentionally NOT scaled with round duration
var timeSpanForBadHeaders = time.Minute * 2

// processComponents struct holds the process components
type processComponents struct {
	drwaOriginalStartup              *drwaOriginalGenerationAttempt
	drwaOriginalExecution            *common.StartupWork
	drwaNativeSaves                  drwaNativeSaveCloser
	drwaNetworkIdentity              *drwaIdentityUnit
	drwaQualificationRetention       *drwaFinalityEvidenceRetention
	drwaPrivateRegistrationAck       *drwa.RegistrationAckPrivateListener
	drwaShardRegistrationTerminal    *drwa.RegistrationAckShardTerminalObserver
	drwaMetaClassification           *drwa.MetaClassification
	drwaShardClassification          *drwa.ShardClassification
	drwaNativeCarrierTypes           process.TxTypeHandler
	drwaConfigurationCandidate       *factoryCore.DRWAConfigurationCandidate
	nodesCoordinator                 nodesCoordinator.NodesCoordinator
	shardCoordinator                 sharding.Coordinator
	mainInterceptorsContainer        process.InterceptorsContainer
	fullArchiveInterceptorsContainer process.InterceptorsContainer
	resolversContainer               dataRetriever.ResolversContainer
	requestersFinder                 dataRetriever.RequestersFinder
	roundHandler                     consensus.RoundHandler
	epochStartTrigger                epochStart.TriggerHandler
	epochStartNotifier               factory.EpochStartNotifier
	forkDetector                     process.ForkDetector
	blockProcessor                   process.BlockProcessor
	executionManager                 process.ExecutionManager
	blackListHandler                 process.TimeCacher
	bootStorer                       process.BootStorer
	headerSigVerifier                process.InterceptedHeaderSigVerifier
	headerIntegrityVerifier          nodeFactory.HeaderIntegrityVerifierHandler
	validatorsStatistics             process.ValidatorStatisticsProcessor
	validatorsProvider               process.ValidatorsProvider
	blockTracker                     process.BlockTracker
	pendingMiniBlocksHandler         process.PendingMiniBlocksHandler
	requestHandler                   process.RequestHandler
	txLogsProcessor                  process.TransactionLogProcessorDatabase
	headerConstructionValidator      process.HeaderConstructionValidator
	mainPeerShardMapper              process.NetworkShardingCollector
	fullArchivePeerShardMapper       process.NetworkShardingCollector
	apiTransactionEvaluator          factory.TransactionEvaluator
	miniBlocksPoolCleaner            process.PoolsCleaner
	miniBlockTracker                 process.MiniBlockTracker
	txsPoolCleaner                   process.PoolsCleaner
	fallbackHeaderValidator          process.FallbackHeaderValidator
	whiteListHandler                 process.WhiteListHandler
	whiteListerVerifiedTxs           process.WhiteListHandler
	historyRepository                dblookupext.HistoryRepository
	importStartHandler               update.ImportStartHandler
	requestedItemsHandler            dataRetriever.RequestedItemsHandler
	importHandler                    update.ImportHandler
	nodeRedundancyHandler            consensus.NodeRedundancyHandler
	currentEpochProvider             dataRetriever.CurrentNetworkEpochProviderHandler
	vmFactoryForTxSimulator          process.VirtualMachinesContainerFactory
	vmFactoryForProcessing           process.VirtualMachinesContainerFactory
	scheduledTxsExecutionHandler     process.ScheduledTxsExecutionHandler
	txsSender                        process.TxsSenderHandler
	hardforkTrigger                  factory.HardforkTrigger
	processedMiniBlocksTracker       process.ProcessedMiniBlocksTracker
	esdtDataStorageForApi            vmcommon.ESDTNFTStorageHandler
	accountsParser                   genesis.AccountsParser
	receiptsRepository               factory.ReceiptsRepository
	sentSignaturesTracker            process.SentSignaturesTracker
	epochSystemSCProcessor           process.EpochStartSystemSCProcessor
	interceptedDataVerifierFactory   process.InterceptedDataVerifierFactory
	epochStartTriggerHanlder         epochStart.TriggerHandler
	aotSelector                      process.AOTTransactionSelector
	transactionProcessor             process.TransactionProcessor
}

// ProcessComponentsFactoryArgs holds the arguments needed to create a process components factory
type ProcessComponentsFactoryArgs struct {
	// Explicit selected payer, tariff, work bounds and native proof owners.
	// Nil keeps the route unregistered; synthetic selections are localnet only.
	DRWAEmergencyRouteSelection *drwa.EmergencyRouteSelection
	// DRWAConfigurationOverlay is an explicit experimental path, with no default.
	// Effective inputs are the final native objects after startup overrides.
	DRWAConfigurationOverlay      string
	DRWAEffectiveConfigs          *config.Configs
	DRWAInitialProgrammes         []drwa.InitialProgrammeEvidence
	DRWAInitialProgrammeLimits    *drwa.InitialProgrammeLimits
	DRWAInitialProgrammeStartup   *config.DRWAInitialProgrammeStartup
	DRWAInitialProgrammeCompanion config.DRWAInitialProgrammeCompanion
	DRWAOriginalExecutedRelease   func(*config.DRWAInitialProgrammeStartup) bool
	D16QualificationTransport     *d16qualification.Transport
	DRWAResolvedConfiguration     *factoryCore.DRWAConfigurationCandidate
	DRWAC7Sources                 DRWAC7NativeSources
	// Explicit same-lease private producer selection; nil leaves C7 on its
	// appointed source path. It never supplies a missing verifier or value.
	DRWAPrivateProducerInputs *drwa.NativePrivateProducerInputs
	// Nil leaves the emergency class unregistered and OPEN closed.
	DRWAEmergencySources   DRWAEmergencyNativeSources
	Config                 config.Config
	RoundConfig            config.RoundConfig
	EpochConfig            config.EpochConfig
	PrefConfigs            config.Preferences
	ImportDBConfig         config.ImportDbConfig
	EconomicsConfig        config.EconomicsConfig
	AccountsParser         genesis.AccountsParser
	SmartContractParser    genesis.InitialSmartContractParser
	GasSchedule            core.GasScheduleNotifier
	NodesCoordinator       nodesCoordinator.NodesCoordinator
	RequestedItemsHandler  dataRetriever.RequestedItemsHandler
	WhiteListHandler       process.WhiteListHandler
	WhiteListerVerifiedTxs process.WhiteListHandler
	MaxRating              uint32
	SystemSCConfig         *config.SystemSmartContractsConfig
	ImportStartHandler     update.ImportStartHandler
	HistoryRepo            dblookupext.HistoryRepository
	FlagsConfig            config.ContextFlagsConfig

	Data                    factory.DataComponentsHolder
	CoreData                factory.CoreComponentsHolder
	Crypto                  factory.CryptoComponentsHolder
	State                   factory.StateComponentsHolder
	Network                 factory.NetworkComponentsHolder
	BootstrapComponents     factory.BootstrapComponentsHolder
	StatusComponents        factory.StatusComponentsHolder
	StatusCoreComponents    factory.StatusCoreComponentsHolder
	TxExecutionOrderHandler common.TxExecutionOrderHandler

	GenesisNonce uint64
	GenesisRound uint64
}

type processComponentsFactory struct {
	drwaEmergencyRouteSelection   *drwa.EmergencyRouteSelection
	drwaDeploymentIdentity        *config.DRWADeploymentIdentityConfig
	drwaIdentityOwner             drwaIdentityLifecycle
	drwaInitialProgrammes         []drwa.InitialProgrammeEvidence
	drwaInitialProgrammeLimits    *drwa.InitialProgrammeLimits
	drwaInitialProgrammeStartup   *config.DRWAInitialProgrammeStartup
	drwaInitialProgrammeCompanion config.DRWAInitialProgrammeCompanion
	// Set only from an independently authenticated original-output receipt.
	// A zero pin keeps the persisted shard registry withheld.
	drwaPersistedProvenancePin  [32]byte
	drwaOriginalExecutingRole   uint32
	drwaOriginalRoleBound       bool
	drwaGeneratedProvenancePin  [32]byte
	drwaGeneratedOriginalRole   uint32
	drwaGeneratedCaptureBound   bool
	drwaStartupProfileParams    *config.DRWAProfileParams
	drwaOriginalExecutedRelease func(*config.DRWAInitialProgrammeStartup) bool
	d16QualificationTransport   *d16qualification.Transport
	drwaOriginalGenesisStarted  atomic.Bool
	drwaCaptureAttempt          *drwaOriginalGenerationAttempt
	drwaConfigurationCandidate  *factoryCore.DRWAConfigurationCandidate
	// drwaRegistrationIngressInputs: see drwaRegistrationIngress.go (the switch).
	drwaRegistrationIngressInputs *drwaRegistrationIngressInputs
	// drwaMetaHeaderTime is the header-time source of the metachain's native
	// execution, set when the classification owner is bound to the System VM.
	drwaMetaHeaderTime  drwaHeaderTimeHolder
	drwaShardHeaderTime drwaHeaderTimeHolder
	// drwaActivationInputs: see drwaActivationIngress.go (the switch).
	drwaActivationInputs   *drwaActivationInputs
	drwaC7Sources          DRWAC7NativeSources
	drwaEmergencySources   DRWAEmergencyNativeSources
	drwaEmergencyHeadOwner *drwa.EmergencyHeadOwner
	drwaC7Activation       *drwa.ActivationIngress
	// Explicit private P07/P11 graph; absent unless the appointed native
	// provider attaches every independent premise before finality construction.
	drwaPrivateProducerInputs *drwa.NativePrivateProducerInputs
	// Selected native producers for the root and terminal convergence families.
	// Neither has a default: an absent source leaves its family slot denying.
	drwaConvergenceRootWriter       *drwa.RootNativeWriter
	drwaConvergenceRetirementReader *drwa.NativeTerminalRetirementReader
	// drwaRegistrationIngress is the ingress installed on this node, if any.
	drwaRegistrationIngress    *drwa.RegistrationIngress
	drwaMetaClassification     *drwa.MetaClassification
	drwaShardClassification    *drwa.ShardClassification
	drwaNativeCarrierTypes     process.TxTypeHandler
	drwaShardRegistrySource    drwa.ShardRegistrySource
	drwaAdminEffectDestination *drwa.AdminEffectFunction
	drwaShardAckSelection      *drwa.RegistrationAckShardSelection
	// The setup half of SP2-38: the shard's owner of the setup phases it
	// produces, and the metachain's setup owners.
	drwaSetupShard             *drwa.SetupShard
	drwaSetupOrigin            *drwa.SetupOrigin
	drwaSetupOperations        *drwa.SetupOperations
	drwaSetupDrivers           *drwa.SetupDrivers
	drwaNativeValidationSource *nativeValidation.NativeValidationSource

	// Native F07 reader shares the setup/dependency owner and execution store.
	drwaHolderDecisionAdmission *drwa.HolderDecisionAdmission
	drwaHolderNativeWriter      *drwa.HolderNativeWriter
	drwaRootGasPhase            *drwa.RootGasPhaseOwner
	drwaRootReplicaCarrier      *drwa.RootNativeReplicaCarrier
	drwaRootPhaseAck            *drwa.RootGasPhaseAckOutcome

	// Set while the components are created; used only on a DRWA deployment.
	drwaHeaderProofVerifier    process.InterceptedHeaderSigVerifier
	drwaFinalityImport         *drwa.FinalityImport
	drwaNativeSaves            *drwaFinalityEvidence
	drwaQualificationRetention *drwaFinalityEvidenceRetention
	drwaRegistrationAckWitness *drwa.RegistrationAckWitnessService
	miniBlockTracker           process.MiniBlockTracker
	config                     config.Config
	roundConfig                config.RoundConfig
	epochConfig                config.EpochConfig
	prefConfigs                config.Preferences
	importDBConfig             config.ImportDbConfig
	economicsConfig            config.EconomicsConfig
	accountsParser             genesis.AccountsParser
	smartContractParser        genesis.InitialSmartContractParser
	gasSchedule                core.GasScheduleNotifier
	nodesCoordinator           nodesCoordinator.NodesCoordinator
	requestedItemsHandler      dataRetriever.RequestedItemsHandler
	whiteListHandler           process.WhiteListHandler
	whiteListerVerifiedTxs     process.WhiteListHandler
	maxRating                  uint32
	systemSCConfig             *config.SystemSmartContractsConfig
	txLogsProcessor            process.TransactionLogProcessor
	importStartHandler         update.ImportStartHandler
	historyRepo                dblookupext.HistoryRepository
	epochNotifier              process.EpochNotifier
	importHandler              update.ImportHandler
	flagsConfig                config.ContextFlagsConfig
	esdtNftStorage             vmcommon.ESDTNFTStorageHandler
	stakingDataProviderAPI     peer.StakingDataProviderAPI
	auctionListSelectorAPI     epochStart.AuctionListSelector

	data                    factory.DataComponentsHolder
	coreData                factory.CoreComponentsHolder
	crypto                  factory.CryptoComponentsHolder
	state                   factory.StateComponentsHolder
	network                 factory.NetworkComponentsHolder
	bootstrapComponents     factory.BootstrapComponentsHolder
	statusComponents        factory.StatusComponentsHolder
	statusCoreComponents    factory.StatusCoreComponentsHolder
	txExecutionOrderHandler common.TxExecutionOrderHandler

	genesisNonce uint64
	genesisRound uint64

	interceptedDataVerifierFactory process.InterceptedDataVerifierFactory
	nodeRedundancyHandler          consensus.NodeRedundancyHandler

	drwaInitialProfileConstruction initialProfileConstruction
}

// NewProcessComponentsFactory will return a new instance of processComponentsFactory
func NewProcessComponentsFactory(args ProcessComponentsFactoryArgs) (*processComponentsFactory, error) {
	err := checkProcessComponentsArgs(args)
	if err != nil {
		return nil, err
	}
	if (args.DRWAEmergencyRouteSelection != nil || !check.IfNil(args.DRWAEmergencySources)) && args.DRWAInitialProgrammeStartup == nil {
		return nil, drwa.ErrEmergencyHead
	}

	startup := args.DRWAInitialProgrammeStartup.Clone()
	profileParams := args.FlagsConfig.DRWAStartupProfileParams
	if profileParams != nil && (startup == nil || !profileParams.MatchesProfileDigest(startup.Minimum.ProfileDigest)) {
		return nil, config.ErrDRWAProfileParams
	}
	drwaCandidate := args.DRWAResolvedConfiguration
	if startup != nil {
		if (len(args.DRWAInitialProgrammes) == 0) != startup.Persisted ||
			!reflect.DeepEqual(args.DRWAInitialProgrammeLimits, &startup.Limits) {
			return nil, drwa.ErrInitialProgrammeLimits
		}
		if !drwaCandidate.MatchesPinnedOverlay(args.DRWAConfigurationOverlay, startup.OverlaySHA256) {
			return nil, drwa.ErrDeploymentIdentity
		}
	} else if drwaCandidate != nil {
		return nil, drwa.ErrDeploymentIdentity
	} else if args.DRWAConfigurationOverlay != "" {
		drwaCandidate, err = factoryCore.NewDRWAConfigurationCandidateFromOverlay(args.DRWAEffectiveConfigs,
			args.DRWAConfigurationOverlay, factoryCore.DRWAConfigurationSupport{ProcessorV1: false, RelayedV3: true})
		if err != nil {
			return nil, err
		}
	}
	if drwaCandidate != nil {
		effective := args.DRWAEffectiveConfigs
		if effective == nil || effective.GeneralConfig == nil || effective.EpochConfig == nil ||
			effective.RoundConfig == nil || effective.EconomicsConfig == nil {
			return nil, drwa.ErrDeploymentIdentity
		}
		if !reflect.DeepEqual(args.DRWAInitialProgrammeCompanion, effective.DRWAInitialProgrammeCompanion) {
			return nil, drwa.ErrDeploymentIdentity
		}
		if !reflect.DeepEqual(args.Config, *effective.GeneralConfig) ||
			!reflect.DeepEqual(args.EpochConfig, *effective.EpochConfig) ||
			!reflect.DeepEqual(args.RoundConfig, *effective.RoundConfig) ||
			!reflect.DeepEqual(args.EconomicsConfig, *effective.EconomicsConfig) {
			return nil, fmt.Errorf("DRWA effective inputs do not match processing inputs")
		}
		epochs, rounds := args.CoreData.EnableEpochsHandler(), args.CoreData.EnableRoundsHandler()
		if check.IfNil(epochs) {
			return nil, process.ErrNilEnableEpochsHandler
		}
		if check.IfNil(rounds) {
			return nil, process.ErrNilEnableRoundsHandler
		}
		expectedEpochs, expectedRounds := drwaCandidate.ActivationInventory()
		if !reflect.DeepEqual(expectedEpochs, epochs.GetAllEnableEpochs()) || !reflect.DeepEqual(expectedRounds, rounds.GetAllEnableRounds()) {
			return nil, fmt.Errorf("DRWA effective activation inputs do not match native core handlers")
		}
	}

	interceptedDataVerifierFactory := interceptorFactory.NewInterceptedDataVerifierFactory(interceptorFactory.InterceptedDataVerifierFactoryArgs{
		InterceptedDataVerifierConfig: args.Config.InterceptedDataVerifier,
	})

	factory := &processComponentsFactory{
		drwaEmergencyRouteSelection:    drwa.CloneEmergencyRouteSelection(args.DRWAEmergencyRouteSelection),
		drwaDeploymentIdentity:         cloneDRWAIdentityConfig(args.Config.GeneralSettings.DRWADeploymentIdentity),
		drwaInitialProgrammes:          drwa.CloneInitialProgrammeEvidence(args.DRWAInitialProgrammes),
		drwaInitialProgrammeLimits:     args.DRWAInitialProgrammeLimits.Clone(),
		drwaInitialProgrammeStartup:    startup,
		drwaInitialProgrammeCompanion:  args.DRWAInitialProgrammeCompanion,
		drwaStartupProfileParams:       profileParams,
		drwaOriginalExecutedRelease:    args.DRWAOriginalExecutedRelease,
		d16QualificationTransport:      args.D16QualificationTransport,
		drwaConfigurationCandidate:     drwaCandidate,
		drwaEmergencySources:           args.DRWAEmergencySources,
		config:                         args.Config,
		epochConfig:                    args.EpochConfig,
		prefConfigs:                    args.PrefConfigs,
		importDBConfig:                 args.ImportDBConfig,
		economicsConfig:                args.EconomicsConfig,
		accountsParser:                 args.AccountsParser,
		smartContractParser:            args.SmartContractParser,
		gasSchedule:                    args.GasSchedule,
		nodesCoordinator:               args.NodesCoordinator,
		data:                           args.Data,
		coreData:                       args.CoreData,
		crypto:                         args.Crypto,
		state:                          args.State,
		network:                        args.Network,
		bootstrapComponents:            args.BootstrapComponents,
		statusComponents:               args.StatusComponents,
		requestedItemsHandler:          args.RequestedItemsHandler,
		whiteListHandler:               args.WhiteListHandler,
		whiteListerVerifiedTxs:         args.WhiteListerVerifiedTxs,
		maxRating:                      args.MaxRating,
		systemSCConfig:                 args.SystemSCConfig,
		importStartHandler:             args.ImportStartHandler,
		historyRepo:                    args.HistoryRepo,
		epochNotifier:                  args.CoreData.EpochNotifier(),
		statusCoreComponents:           args.StatusCoreComponents,
		flagsConfig:                    args.FlagsConfig,
		txExecutionOrderHandler:        args.TxExecutionOrderHandler,
		genesisNonce:                   args.GenesisNonce,
		genesisRound:                   args.GenesisRound,
		roundConfig:                    args.RoundConfig,
		interceptedDataVerifierFactory: interceptedDataVerifierFactory,
	}
	if startup != nil && startup.Persisted {
		factory.drwaPersistedProvenancePin = args.DRWAInitialProgrammeCompanion.PersistedProvenancePin
		factory.drwaOriginalExecutingRole = args.DRWAInitialProgrammeCompanion.OriginalExecutingRole
		factory.drwaOriginalRoleBound = args.DRWAInitialProgrammeCompanion.OriginalRoleBound
	}
	factory.configureDRWASyntheticLifecycle()
	if err = factory.admitDRWAC7Sources(args.DRWAC7Sources); err != nil {
		return nil, err
	}
	if args.DRWAPrivateProducerInputs != nil {
		if factory.drwaC7Sources == nil {
			return nil, drwa.ErrNativePrivateProducerInputs
		}
		if err = factory.AttachDRWAPrivateProducerInputs(args.DRWAPrivateProducerInputs); err != nil {
			return nil, err
		}
	}
	return factory, nil
}

// TODO: Think if it would make sense here to create an array of closable interfaces

// Create will create and return a struct containing process components
func (pcf *processComponentsFactory) Create() (components *processComponents, returnErr error) {
	var identity *drwaIdentityUnit
	var freshIdentity *drwa.DeploymentIdentity
	var err error
	if pcf.drwaInitialProgrammeStartup == nil {
		if pcf.drwaDeploymentIdentity != nil {
			return nil, drwa.ErrDeploymentIdentity
		}
		identity, err = pcf.openConfiguredDRWAIdentity()
	} else if pcf.drwaInitialProgrammeStartup.Persisted {
		if pcf.config.Hardfork.AfterHardFork || pcf.config.HardforkRecoveryCheckpoint.Enabled ||
			pcf.importDBConfig.IsImportDBMode ||
			pcf.flagsConfig.CleanupStorage || pcf.flagsConfig.ForceStartFromNetwork || pcf.flagsConfig.RepopulateTokensSupplies ||
			check.IfNil(pcf.bootstrapComponents) || check.IfNil(pcf.bootstrapComponents.EpochBootstrapParams()) ||
			pcf.bootstrapComponents.EpochBootstrapParams().Epoch() <= pcf.config.EpochStartConfig.GenesisEpoch ||
			check.IfNil(pcf.coreData) || check.IfNil(pcf.coreData.PathHandler()) ||
			pcf.coreData.PathHandler().DatabasePath() != pcf.drwaInitialProgrammeStartup.OriginalDatabasePath {
			return nil, drwa.ErrDeploymentIdentity
		}
		if err = CheckDRWARestartIdentity(pcf.coreData.PathHandler().DatabasePath(), pcf.drwaDeploymentIdentity, pcf.drwaInitialProgrammeStartup, pcf.drwaInitialProgrammeCompanion, &pcf.config); err != nil {
			return nil, err
		}
		// Native later-epoch bootstrap already uses the non-provisioning path.
		identity, err = pcf.openConfiguredDRWAIdentity()
		if err == nil && identity == nil {
			return nil, drwa.ErrDeploymentIdentity
		}
	} else {
		// A configured original-generation attempt may have reached native
		// persistence even when Create returned an error.
		if !pcf.drwaOriginalGenesisStarted.CompareAndSwap(false, true) {
			return nil, drwa.ErrDeploymentIdentity
		}
		freshIdentity, err = pcf.prepareOriginalDRWAGenesis()
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if components == nil && identity != nil {
			returnErr = errors.Join(returnErr, identity.Close())
		}
	}()
	if freshIdentity != nil {
		if _, classified := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs(); classified {
			pcf.drwaCaptureAttempt = &drwaOriginalGenerationAttempt{chunkWorkers: make(map[drwaStartupChunkWorker]struct{})}
			defer func() {
				if components == nil {
					returnErr = pcf.drwaCaptureAttempt.retire(returnErr)
				}
				pcf.drwaCaptureAttempt = nil
			}()
			if !check.IfNil(pcf.interceptedDataVerifierFactory) {
				pcf.drwaCaptureAttempt.closeOnFailure(pcf.interceptedDataVerifierFactory.Close)
			}
		}
	}
	genesisUnixTime := common.GetGenesisUnixTimestampFromStartTime(pcf.coreData.GenesisTime(), pcf.coreData.EnableEpochsHandler())
	currentEpochProvider, err := epochProviders.CreateCurrentEpochProvider(
		pcf.coreData.ChainParametersHandler(),
		genesisUnixTime,
		pcf.prefConfigs.Preferences.FullArchive,
		pcf.coreData.EnableEpochsHandler(),
		pcf.config.StoragePruning.AssumedPeersNumActivePersisters,
		pcf.config.HardforkRecoveryCheckpoint.Enabled,
	)
	if err != nil {
		return nil, err
	}

	pcf.epochNotifier.RegisterNotifyHandler(currentEpochProvider)

	appStatusHandler := pcf.statusCoreComponents.AppStatusHandler()
	startupWork := pcf.drwaCaptureWork()
	pcf.data.Datapool().Proofs().RegisterEquivocationHandler(func(_ data.HeaderProofHandler, _ []data.HeaderProofHandler) {
		if startupWork.Enter() {
			defer startupWork.Done()
			appStatusHandler.Increment(common.MetricNumEquivocationProofs)
		}
	})

	fallbackHeaderValidator, err := fallback.NewFallbackHeaderValidator(
		pcf.data.Datapool().Headers(),
		pcf.coreData.InternalMarshalizer(),
		pcf.data.StorageService(),
		pcf.coreData.EnableRoundsHandler(),
		pcf.coreData.CommonConfigsHandler(),
	)
	if err != nil {
		return nil, err
	}

	argsHeaderSig := &headerCheck.ArgsHeaderSigVerifier{
		Marshalizer:             pcf.coreData.InternalMarshalizer(),
		Hasher:                  pcf.coreData.Hasher(),
		NodesCoordinator:        pcf.nodesCoordinator,
		MultiSigContainer:       pcf.crypto.MultiSignerContainer(),
		SingleSigVerifier:       pcf.crypto.BlockSigner(),
		KeyGen:                  pcf.crypto.BlockSignKeyGen(),
		FallbackHeaderValidator: fallbackHeaderValidator,
		EnableEpochsHandler:     pcf.coreData.EnableEpochsHandler(),
		HeadersPool:             pcf.data.Datapool().Headers(),
		ProofsPool:              pcf.data.Datapool().Proofs(),
		StorageService:          pcf.data.StorageService(),
		PubKeysHandler:          pcf.crypto.ConsensusSigningHandler(),
	}
	headerSigVerifier, err := headerCheck.NewHeaderSigVerifier(argsHeaderSig)
	if err != nil {
		return nil, err
	}
	pcf.drwaHeaderProofVerifier = headerSigVerifier

	mainPeerShardMapper, err := pcf.prepareNetworkShardingCollectorForMessenger(pcf.network.NetworkMessenger())
	if err != nil {
		return nil, err
	}
	fullArchivePeerShardMapper, err := pcf.prepareNetworkShardingCollectorForMessenger(pcf.network.FullArchiveNetworkMessenger())
	if err != nil {
		return nil, err
	}

	err = pcf.network.InputAntiFloodHandler().SetPeerValidatorMapper(mainPeerShardMapper)
	if err != nil {
		return nil, err
	}

	resolversContainerFactory, err := pcf.newResolverContainerFactory()
	if err != nil {
		return nil, err
	}

	resolversContainer, err := resolversContainerFactory.Create()
	if err != nil {
		return nil, err
	}

	pcf.drwaCaptureAttempt.closeOnFailure(resolversContainer.Close)

	requestersContainerFactory, err := pcf.newRequestersContainerFactory(currentEpochProvider)
	if err != nil {
		return nil, err
	}

	requestersContainer, err := requestersContainerFactory.Create()
	if err != nil {
		return nil, err
	}

	pcf.drwaCaptureAttempt.closeOnFailure(requestersContainer.Close)

	requestersFinder, err := containers.NewRequestersFinder(requestersContainer, pcf.bootstrapComponents.ShardCoordinator())
	if err != nil {
		return nil, err
	}

	requestHandler, err := requestHandlers.NewResolverRequestHandler(
		requestersFinder,
		pcf.requestedItemsHandler,
		pcf.whiteListHandler,
		common.MaxTxsToRequest,
		pcf.bootstrapComponents.ShardCoordinator().SelfId(),
		time.Second,
		time.Duration(pcf.config.Requesters.RequestProofByNonceDelayMs)*time.Millisecond,
	)
	if err != nil {
		return nil, err
	}

	requestHandler.SetStartupWork(startupWork)

	txLogsStorage, err := pcf.data.StorageService().GetStorer(dataRetriever.TxLogsUnit)
	if err != nil {
		return nil, err
	}

	if !pcf.config.LogsAndEvents.SaveInStorageEnabled && pcf.config.DbLookupExtensions.Enabled {
		log.Warn("processComponentsFactory.Create() node will save logs in storage because DbLookupExtensions is enabled")
	}

	saveLogsInStorage := pcf.config.LogsAndEvents.SaveInStorageEnabled || pcf.config.DbLookupExtensions.Enabled
	txLogsProcessor, err := transactionLog.NewTxLogProcessor(transactionLog.ArgTxLogProcessor{
		Storer:               txLogsStorage,
		Marshalizer:          pcf.coreData.InternalMarshalizer(),
		SaveInStorageEnabled: saveLogsInStorage,
	})
	if err != nil {
		return nil, err
	}

	scheduledSCRSStorer, err := pcf.data.StorageService().GetStorer(dataRetriever.ScheduledSCRsUnit)
	if err != nil {
		return nil, err
	}

	scheduledTxsExecutionHandler, err := preprocess.NewScheduledTxsExecution(
		&disabled.TxProcessor{},
		&disabled.TxCoordinator{},
		scheduledSCRSStorer,
		pcf.coreData.InternalMarshalizer(),
		pcf.coreData.Hasher(),
		pcf.bootstrapComponents.ShardCoordinator(),
		pcf.txExecutionOrderHandler,
	)
	if err != nil {
		return nil, err
	}

	pcf.txLogsProcessor = txLogsProcessor
	genesisBlocks, initialTxs, err := pcf.generateGenesisHeadersAndApplyInitialBalances()
	if err != nil {
		return nil, err
	}

	genesisAccounts, err := pcf.indexAndReturnGenesisAccounts()
	if err != nil {
		log.Warn("cannot index genesis accounts", "error", err)
	}

	genesisMetaBlock, validatorStatisticsProcessor, err := pcf.finalizeGenesisHeaders(genesisBlocks)
	if err != nil {
		return nil, err
	}

	if freshIdentity != nil {
		identity, err = pcf.openFinalizedDRWAGenesis(freshIdentity, genesisMetaBlock)
		if err != nil {
			return nil, err
		}
	}

	epochStartTrigger, err := pcf.newEpochStartTrigger(requestHandler)
	if err != nil {
		return nil, err
	}

	pcf.drwaCaptureAttempt.stopOnFailure(epochStartTrigger.Close)

	requestHandler.SetEpoch(epochStartTrigger.Epoch())

	err = dataRetriever.SetEpochHandlerToHdrResolver(resolversContainer, epochStartTrigger)
	if err != nil {
		return nil, err
	}
	err = dataRetriever.SetEpochHandlerToHdrRequester(requestersContainer, epochStartTrigger)
	if err != nil {
		return nil, err
	}

	log.Debug("Validator stats created", "validatorStatsRootHash", genesisMetaBlock.GetValidatorStatsRootHash())

	err = pcf.prepareGenesisBlock(genesisBlocks)
	if err != nil {
		return nil, err
	}

	bootStr, err := pcf.data.StorageService().GetStorer(dataRetriever.BootstrapUnit)
	if err != nil {
		return nil, err
	}

	bootStorer, err := bootstrapStorage.NewBootstrapStorer(pcf.coreData.InternalMarshalizer(), bootStr)
	if err != nil {
		return nil, err
	}

	argsHeaderValidator := block.ArgsHeaderValidator{
		Hasher:              pcf.coreData.Hasher(),
		Marshalizer:         pcf.coreData.InternalMarshalizer(),
		EnableEpochsHandler: pcf.coreData.EnableEpochsHandler(),
	}
	headerValidator, err := block.NewHeaderValidator(argsHeaderValidator)
	if err != nil {
		return nil, err
	}

	blockTracker, err := pcf.newBlockTracker(
		headerValidator,
		requestHandler,
		genesisBlocks,
	)
	if err != nil {
		return nil, err
	}

	pcf.drwaCaptureAttempt.stopOnFailure(blockTracker.Close)

	argsMiniBlocksPoolsCleaner := poolsCleaner.ArgMiniBlocksPoolsCleaner{
		ArgBasePoolsCleaner: poolsCleaner.ArgBasePoolsCleaner{
			StartupWork:           startupWork,
			RoundHandler:          pcf.coreData.RoundHandler(),
			ShardCoordinator:      pcf.bootstrapComponents.ShardCoordinator(),
			ProcessConfigsHandler: pcf.coreData.ProcessConfigsHandler(),
		},
		MiniblocksPool: pcf.data.Datapool().MiniBlocks(),
	}
	mbsPoolsCleaner, err := poolsCleaner.NewMiniBlocksPoolsCleaner(argsMiniBlocksPoolsCleaner)
	if err != nil {
		return nil, fmt.Errorf("%w in processComponentsFactory.Create for NewMiniBlocksPoolsCleaner", err)
	}

	pcf.drwaCaptureAttempt.stopOnFailure(mbsPoolsCleaner.Close)

	mbsPoolsCleaner.StartCleaning()

	argsBasePoolsCleaner := poolsCleaner.ArgTxsPoolsCleaner{
		ArgBasePoolsCleaner: poolsCleaner.ArgBasePoolsCleaner{
			StartupWork:           startupWork,
			RoundHandler:          pcf.coreData.RoundHandler(),
			ShardCoordinator:      pcf.bootstrapComponents.ShardCoordinator(),
			ProcessConfigsHandler: pcf.coreData.ProcessConfigsHandler(),
		},
		AddressPubkeyConverter: pcf.coreData.AddressPubKeyConverter(),
		DataPool:               pcf.data.Datapool(),
	}
	txsPoolsCleaner, err := poolsCleaner.NewTxsPoolsCleaner(argsBasePoolsCleaner)
	if err != nil {
		return nil, fmt.Errorf("%w in processComponentsFactory.Create for NewTxsPoolsCleaner", err)
	}

	pcf.drwaCaptureAttempt.stopOnFailure(txsPoolsCleaner.Close)

	txsPoolsCleaner.StartCleaning()

	miniBlockTracker, err := track.NewMiniBlockTrackWithStartupWork(
		pcf.data.Datapool(),
		blockTracker,
		pcf.bootstrapComponents.ShardCoordinator(),
		pcf.whiteListHandler,
		startupWork,
	)
	if err != nil {
		return nil, err
	}
	pcf.miniBlockTracker = miniBlockTracker

	hardforkTrigger, err := pcf.createHardforkTrigger(epochStartTrigger)
	if err != nil {
		return nil, err
	}

	interceptorContainerFactory, blackListHandler, err := pcf.newInterceptorContainerFactory(
		headerSigVerifier,
		pcf.bootstrapComponents.HeaderIntegrityVerifier(),
		blockTracker,
		epochStartTrigger,
		requestHandler,
		mainPeerShardMapper,
		fullArchivePeerShardMapper,
		hardforkTrigger,
	)
	if err != nil {
		return nil, err
	}

	// TODO refactor all these factory calls
	mainInterceptorsContainer, fullArchiveInterceptorsContainer, err := interceptorContainerFactory.Create()
	if err != nil {
		return nil, err
	}

	pcf.drwaCaptureAttempt.closeOnFailure(mainInterceptorsContainer.Close)

	exportFactoryHandler, err := pcf.createExportFactoryHandler(
		headerValidator,
		requestHandler,
		resolversContainer,
		requestersContainer,
		mainInterceptorsContainer,
		fullArchiveInterceptorsContainer,
		headerSigVerifier,
		blockTracker,
	)
	if err != nil {
		return nil, err
	}

	err = hardforkTrigger.SetExportFactoryHandler(exportFactoryHandler)
	if err != nil {
		return nil, err
	}

	var pendingMiniBlocksHandler process.PendingMiniBlocksHandler
	pendingMiniBlocksHandler, err = pendingMb.NewNilPendingMiniBlocks()
	if err != nil {
		return nil, err
	}
	if pcf.bootstrapComponents.ShardCoordinator().SelfId() == core.MetachainShardId {
		pendingMiniBlocksHandler, err = pendingMb.NewPendingMiniBlocks(pcf.data.Datapool().Headers())
		if err != nil {
			return nil, err
		}
	}

	forkDetector, err := pcf.newForkDetector(blackListHandler, blockTracker)
	if err != nil {
		return nil, err
	}

	esdtDataStorageArgs := vmcommonBuiltInFunctions.ArgsNewESDTDataStorage{
		Accounts:              pcf.state.AccountsAdapterAPI(),
		GlobalSettingsHandler: disabled.NewDisabledGlobalSettingHandler(),
		Marshalizer:           pcf.coreData.InternalMarshalizer(),
		ShardCoordinator:      pcf.bootstrapComponents.ShardCoordinator(),
		EnableEpochsHandler:   pcf.coreData.EnableEpochsHandler(),
	}
	pcf.esdtNftStorage, err = vmcommonBuiltInFunctions.NewESDTDataStorage(esdtDataStorageArgs)
	if err != nil {
		return nil, err
	}

	processedMiniBlocksTracker := processedMb.NewProcessedMiniBlocksTracker()

	receiptsRepository, err := receipts.NewReceiptsRepository(receipts.ArgsNewReceiptsRepository{
		Store:      pcf.data.StorageService(),
		Marshaller: pcf.coreData.InternalMarshalizer(),
		Hasher:     pcf.coreData.Hasher(),
	})
	if err != nil {
		return nil, err
	}

	blockCutoffProcessingHandler, err := cutoff.CreateBlockProcessingCutoffHandler(pcf.prefConfigs.BlockProcessingCutoff)
	if err != nil {
		return nil, err
	}

	sentSignaturesTracker, err := track.NewSentSignaturesTracker(pcf.crypto.KeysHandler())
	if err != nil {
		return nil, fmt.Errorf("%w when assembling components for the sent signatures tracker", err)
	}

	blocksCache := headersCache.NewHeaderBodyCache(pcf.config.HeaderBodyCacheConfig)
	executionResultsTracker, err := executionTrack.NewExecutionResultsTracker(pcf.state.StateAccessesCollector())
	if err != nil {
		return nil, err
	}

	argExecManager := executionManager.ArgsExecutionManager{
		BlocksCache:             blocksCache,
		ExecutionResultsTracker: executionResultsTracker,
		BlockChain:              pcf.data.Blockchain(),
		Headers:                 pcf.data.Datapool().Headers(),
		PostProcessTransactions: pcf.data.Datapool().PostProcessTransactions(),
		ExecutedMiniBlocks:      pcf.data.Datapool().ExecutedMiniBlocks(),
		StorageService:          pcf.data.StorageService(),
		Marshaller:              pcf.coreData.InternalMarshalizer(),
		ShardCoordinator:        pcf.bootstrapComponents.ShardCoordinator(),
	}
	execManager, err := executionManager.NewExecutionManager(argExecManager)
	if err != nil {
		return nil, err
	}

	pcf.drwaCaptureAttempt.stopOnFailure(execManager.Close)

	observerBLSPrivateKey, observerBLSPublicKey := pcf.crypto.BlockSignKeyGen().GeneratePair()
	observerBLSPublicKeyBuff, err := observerBLSPublicKey.ToByteArray()
	if err != nil {
		return nil, fmt.Errorf("error generating observerBLSPublicKeyBuff, %w", err)
	} else {
		log.Debug("generated BLS private key for redundancy handler. This key will be used on heartbeat messages "+
			"if the node is in backup mode and the main node is active", "hex public key", observerBLSPublicKeyBuff)
	}

	nodeRedundancyArg := redundancy.ArgNodeRedundancy{
		RedundancyLevel:       int(pcf.prefConfigs.Preferences.RedundancyLevel),
		ProcessConfigsHandler: pcf.coreData.ProcessConfigsHandler(),
		Messenger:             pcf.network.NetworkMessenger(),
		ObserverPrivateKey:    observerBLSPrivateKey,
	}
	nodeRedundancyHandler, err := redundancy.NewNodeRedundancy(nodeRedundancyArg)
	if err != nil {
		return nil, err
	}
	pcf.nodeRedundancyHandler = nodeRedundancyHandler

	blockProcessorComponents, err := pcf.newBlockProcessor(
		requestHandler,
		forkDetector,
		epochStartTrigger,
		bootStorer,
		validatorStatisticsProcessor,
		headerValidator,
		blockTracker,
		pendingMiniBlocksHandler,
		pcf.coreData.WasmVMChangeLocker(),
		scheduledTxsExecutionHandler,
		processedMiniBlocksTracker,
		receiptsRepository,
		blockCutoffProcessingHandler,
		pcf.state.MissingTrieNodesNotifier(),
		sentSignaturesTracker,
		execManager,
	)
	if err != nil {
		return nil, err
	}

	pcf.drwaCaptureAttempt.closeOnFailure(blockProcessorComponents.aotSelector.Close, blockProcessorComponents.closeUnpublished)

	if pcf.drwaCaptureAttempt != nil {
		err = pcf.drwaCaptureAttempt.capture(func() error {
			return pcf.recordOriginalGenerationProvenance(genesisBlocks)
		}, nil)
		if err != nil {
			return nil, err
		}
	}

	signalProcessCompletionChan := make(chan uint64, 1)
	executionWork := pcf.drwaCaptureWork()
	if freshIdentity != nil && executionWork == nil {
		executionWork = &common.StartupWork{}
	}
	argsHeadersExecutor := asyncExecution.ArgsHeadersExecutor{
		BlocksCache:                 blocksCache,
		ExecutionTracker:            executionResultsTracker,
		BlockProcessor:              blockProcessorComponents.blockProcessor,
		BlockChain:                  pcf.data.Blockchain(),
		SignalProcessCompletionChan: signalProcessCompletionChan,
		StartupWork:                 executionWork,
	}
	pcf.configureDRWARollbackExecutor(&argsHeadersExecutor)
	headersExecutor, err := asyncExecution.NewHeadersExecutor(argsHeadersExecutor)
	if err != nil {
		return nil, err
	}

	err = execManager.SetHeadersExecutor(headersExecutor)
	if err != nil {
		return nil, err
	}

	if freshIdentity == nil {
		execManager.StartExecution()
	}

	startEpochNum := pcf.bootstrapComponents.EpochBootstrapParams().Epoch()
	if startEpochNum == 0 {
		err = pcf.indexGenesisBlocks(genesisBlocks, initialTxs, genesisAccounts)
		if err != nil {
			return nil, err
		}
	}

	cacheRefreshDuration := time.Duration(pcf.config.ValidatorStatistics.CacheRefreshIntervalInSec) * time.Second
	argVSP := peer.ArgValidatorsProvider{
		NodesCoordinator:             pcf.nodesCoordinator,
		StartEpoch:                   startEpochNum,
		EpochStartEventNotifier:      pcf.coreData.EpochStartNotifierWithConfirm(),
		CacheRefreshIntervalDuration: cacheRefreshDuration,
		ValidatorStatistics:          validatorStatisticsProcessor,
		MaxRating:                    pcf.maxRating,
		ValidatorPubKeyConverter:     pcf.coreData.ValidatorPubKeyConverter(),
		AddressPubKeyConverter:       pcf.coreData.AddressPubKeyConverter(),
		AuctionListSelector:          pcf.auctionListSelectorAPI,
		StakingDataProvider:          pcf.stakingDataProviderAPI,
	}

	validatorsProvider, err := peer.NewValidatorsProvider(argVSP)
	if err != nil {
		return nil, err
	}

	pcf.drwaCaptureAttempt.stopOnFailure(validatorsProvider.Close)

	conversionBase := 10
	genesisNodePrice, ok := big.NewInt(0).SetString(pcf.systemSCConfig.StakingSystemSCConfig.GenesisNodePrice, conversionBase)
	if !ok {
		return nil, errors.New("invalid genesis node price")
	}

	nodesSetupChecker, err := checking.NewNodesSetupChecker(
		pcf.accountsParser,
		genesisNodePrice,
		pcf.coreData.ValidatorPubKeyConverter(),
		pcf.crypto.BlockSignKeyGen(),
	)
	if err != nil {
		return nil, err
	}

	err = nodesSetupChecker.Check(pcf.coreData.GenesisNodesSetup().AllInitialNodes())
	if err != nil {
		return nil, err
	}

	dataPacker, err := partitioning.NewSimpleDataPacker(pcf.coreData.InternalMarshalizer())
	if err != nil {
		return nil, err
	}
	args := txsSender.ArgsTxsSenderWithAccumulator{
		Marshaller:             pcf.coreData.InternalMarshalizer(),
		ShardCoordinator:       pcf.bootstrapComponents.ShardCoordinator(),
		NetworkMessenger:       pcf.network.NetworkMessenger(),
		DataPacker:             dataPacker,
		AntifloodConfigHandler: pcf.coreData.AntifloodConfigsHandler(),
	}
	txsSenderWithAccumulator, err := txsSender.NewTxsSenderWithAccumulator(args)
	if err != nil {
		return nil, err
	}

	pcf.drwaCaptureAttempt.stopOnFailure(txsSenderWithAccumulator.Close)

	apiTransactionEvaluator, vmFactoryForTxSimulate, err := pcf.createAPITransactionEvaluator(epochStartTrigger)
	if err != nil {
		return nil, fmt.Errorf("%w when assembling components for the transactions simulator processor", err)
	}

	pcf.drwaCaptureAttempt.closeOnFailure(vmFactoryForTxSimulate.Close)

	// A separately admitted lifecycle-only client is required for the
	// private service; ordinary and readiness packages install no listener.
	privateAck, err := pcf.drwaRegistrationAckWitness.StartPrivateRegistrationAckListener()
	if err != nil {
		return nil, err
	}
	shardTerminal, err := pcf.drwaShardAckSelection.StartNativeApplicationTerminalObserver()
	if err != nil {
		log.LogIfError(privateAck.Close())
		return nil, err
	}
	// An original-start failure above this point can still unwind the factory.
	// Keep its executor idle until the managed component set can take ownership.
	if freshIdentity != nil {
		execManager.StartExecution()
	}
	return &processComponents{
		drwaOriginalStartup:              pcf.drwaCaptureAttempt,
		drwaOriginalExecution:            executionWork,
		drwaNativeSaves:                  pcf.drwaNativeSaveCloser(),
		drwaPrivateRegistrationAck:       privateAck,
		drwaShardRegistrationTerminal:    shardTerminal,
		drwaNetworkIdentity:              identity,
		drwaQualificationRetention:       pcf.drwaQualificationRetention,
		drwaMetaClassification:           pcf.drwaMetaClassification,
		drwaShardClassification:          pcf.drwaShardClassification,
		drwaNativeCarrierTypes:           pcf.drwaNativeCarrierTypes,
		drwaConfigurationCandidate:       pcf.drwaConfigurationCandidate,
		nodesCoordinator:                 pcf.nodesCoordinator,
		shardCoordinator:                 pcf.bootstrapComponents.ShardCoordinator(),
		mainInterceptorsContainer:        mainInterceptorsContainer,
		fullArchiveInterceptorsContainer: fullArchiveInterceptorsContainer,
		resolversContainer:               resolversContainer,
		requestersFinder:                 requestersFinder,
		roundHandler:                     pcf.coreData.RoundHandler(),
		forkDetector:                     forkDetector,
		blockProcessor:                   blockProcessorComponents.blockProcessor,
		executionManager:                 execManager,
		epochStartTrigger:                epochStartTrigger,
		epochStartNotifier:               pcf.coreData.EpochStartNotifierWithConfirm(),
		blackListHandler:                 blackListHandler,
		bootStorer:                       bootStorer,
		headerSigVerifier:                headerSigVerifier,
		validatorsStatistics:             validatorStatisticsProcessor,
		validatorsProvider:               validatorsProvider,
		blockTracker:                     blockTracker,
		pendingMiniBlocksHandler:         pendingMiniBlocksHandler,
		requestHandler:                   requestHandler,
		txLogsProcessor:                  txLogsProcessor,
		headerConstructionValidator:      headerValidator,
		headerIntegrityVerifier:          pcf.bootstrapComponents.HeaderIntegrityVerifier(),
		mainPeerShardMapper:              mainPeerShardMapper,
		fullArchivePeerShardMapper:       fullArchivePeerShardMapper,
		apiTransactionEvaluator:          apiTransactionEvaluator,
		miniBlocksPoolCleaner:            mbsPoolsCleaner,
		miniBlockTracker:                 miniBlockTracker,
		txsPoolCleaner:                   txsPoolsCleaner,
		fallbackHeaderValidator:          fallbackHeaderValidator,
		whiteListHandler:                 pcf.whiteListHandler,
		whiteListerVerifiedTxs:           pcf.whiteListerVerifiedTxs,
		historyRepository:                pcf.historyRepo,
		importStartHandler:               pcf.importStartHandler,
		requestedItemsHandler:            pcf.requestedItemsHandler,
		importHandler:                    pcf.importHandler,
		nodeRedundancyHandler:            nodeRedundancyHandler,
		currentEpochProvider:             currentEpochProvider,
		vmFactoryForTxSimulator:          vmFactoryForTxSimulate,
		vmFactoryForProcessing:           blockProcessorComponents.vmFactoryForProcessing,
		epochSystemSCProcessor:           blockProcessorComponents.epochSystemSCProcessor,
		scheduledTxsExecutionHandler:     scheduledTxsExecutionHandler,
		txsSender:                        txsSenderWithAccumulator,
		hardforkTrigger:                  hardforkTrigger,
		processedMiniBlocksTracker:       processedMiniBlocksTracker,
		esdtDataStorageForApi:            pcf.esdtNftStorage,
		accountsParser:                   pcf.accountsParser,
		receiptsRepository:               receiptsRepository,
		sentSignaturesTracker:            sentSignaturesTracker,
		interceptedDataVerifierFactory:   pcf.interceptedDataVerifierFactory,
		epochStartTriggerHanlder:         epochStartTrigger,
		aotSelector:                      blockProcessorComponents.aotSelector,
		transactionProcessor:             blockProcessorComponents.transactionProcessor,
	}, nil
}

// finalizeGenesisHeaders preserves the native header/storage and statistics
// initialization order and returns the finalized metachain object.
func (pcf *processComponentsFactory) finalizeGenesisHeaders(genesisBlocks map[uint32]data.HeaderHandler) (
	data.MetaHeaderHandler, process.ValidatorStatisticsProcessor, error) {
	genesisBlock, ok := genesisBlocks[core.MetachainShardId]
	if !ok {
		return nil, nil, errors.New("genesis meta block does not exist")
	}

	genesisMetaBlock, ok := genesisBlock.(data.MetaHeaderHandler)
	if !ok {
		return nil, nil, errors.New("genesis meta block invalid")
	}

	err := pcf.setGenesisHeader(genesisBlocks)
	if err != nil {
		return nil, nil, err
	}

	validatorStatisticsProcessor, err := pcf.newValidatorStatisticsProcessor()
	if err != nil {
		return nil, nil, err
	}

	validatorStatsRootHash, err := validatorStatisticsProcessor.RootHash()
	if err != nil {
		return nil, nil, err
	}

	err = genesisMetaBlock.SetValidatorStatsRootHash(validatorStatsRootHash)
	if err != nil {
		return nil, nil, err
	}

	return genesisMetaBlock, validatorStatisticsProcessor, nil
}

func (pcf *processComponentsFactory) newValidatorStatisticsProcessor() (process.ValidatorStatisticsProcessor, error) {
	storageService := pcf.data.StorageService()

	var peerDataPool peer.DataPool = pcf.data.Datapool()
	if pcf.bootstrapComponents.ShardCoordinator().SelfId() < pcf.bootstrapComponents.ShardCoordinator().NumberOfShards() {
		peerDataPool = pcf.data.Datapool()
	}

	hardforkConfig := pcf.config.Hardfork
	ratingEnabledEpoch := uint32(0)
	if hardforkConfig.AfterHardFork {
		ratingEnabledEpoch = hardforkConfig.StartEpoch + hardforkConfig.ValidatorGracePeriodInEpochs
	}

	genesisHeader := pcf.data.Blockchain().GetGenesisHeader()
	if check.IfNil(genesisHeader) {
		return nil, errorsMx.ErrGenesisBlockNotInitialized
	}

	arguments := peer.ArgValidatorStatisticsProcessor{
		PeerAdapter:           pcf.state.PeerAccounts(),
		PubkeyConv:            pcf.coreData.ValidatorPubKeyConverter(),
		NodesCoordinator:      pcf.nodesCoordinator,
		ShardCoordinator:      pcf.bootstrapComponents.ShardCoordinator(),
		DataPool:              peerDataPool,
		StorageService:        storageService,
		Marshalizer:           pcf.coreData.InternalMarshalizer(),
		Rater:                 pcf.coreData.Rater(),
		MaxComputableRounds:   pcf.config.GeneralSettings.MaxComputableRounds,
		RewardsHandler:        pcf.coreData.EconomicsData(),
		NodesSetup:            pcf.coreData.GenesisNodesSetup(),
		RatingEnableEpoch:     ratingEnabledEpoch,
		GenesisNonce:          genesisHeader.GetNonce(),
		EnableEpochsHandler:   pcf.coreData.EnableEpochsHandler(),
		ProcessConfigsHandler: pcf.coreData.ProcessConfigsHandler(),
	}

	return peer.NewValidatorStatisticsProcessor(arguments)
}

func (pcf *processComponentsFactory) newEpochStartTrigger(requestHandler epochStart.RequestHandler) (epochStart.TriggerHandler, error) {
	shardCoordinator := pcf.bootstrapComponents.ShardCoordinator()
	if shardCoordinator.SelfId() < shardCoordinator.NumberOfShards() {
		argsHeaderValidator := block.ArgsHeaderValidator{
			Hasher:              pcf.coreData.Hasher(),
			Marshalizer:         pcf.coreData.InternalMarshalizer(),
			EnableEpochsHandler: pcf.coreData.EnableEpochsHandler(),
		}
		headerValidator, err := block.NewHeaderValidator(argsHeaderValidator)
		if err != nil {
			return nil, err
		}

		argsPeerMiniBlockSyncer := shardchain.ArgPeerMiniBlockSyncer{
			MiniBlocksPool:     pcf.data.Datapool().MiniBlocks(),
			ValidatorsInfoPool: pcf.data.Datapool().ValidatorsInfo(),
			RequestHandler:     requestHandler,
		}

		peerMiniBlockSyncer, err := shardchain.NewPeerMiniBlockSyncer(argsPeerMiniBlockSyncer)
		if err != nil {
			return nil, err
		}

		argEpochStart := &shardchain.ArgsShardEpochStartTrigger{
			StartupWork:                pcf.drwaCaptureWork(),
			IsImportDBMode:             pcf.importDBConfig.IsImportDBMode,
			Marshalizer:                pcf.coreData.InternalMarshalizer(),
			Hasher:                     pcf.coreData.Hasher(),
			HeaderValidator:            headerValidator,
			Uint64Converter:            pcf.coreData.Uint64ByteSliceConverter(),
			DataPool:                   pcf.data.Datapool(),
			Storage:                    pcf.data.StorageService(),
			RequestHandler:             requestHandler,
			ShardID:                    shardCoordinator.SelfId(),
			Epoch:                      pcf.bootstrapComponents.EpochBootstrapParams().Epoch(),
			EpochStartNotifier:         pcf.coreData.EpochStartNotifierWithConfirm(),
			Validity:                   process.MetaBlockValidity,
			Finality:                   process.BlockFinality,
			PeerMiniBlocksSyncer:       peerMiniBlockSyncer,
			RoundHandler:               pcf.coreData.RoundHandler(),
			AppStatusHandler:           pcf.statusCoreComponents.AppStatusHandler(),
			EnableEpochsHandler:        pcf.coreData.EnableEpochsHandler(),
			ProcessConfigsHandler:      pcf.coreData.ProcessConfigsHandler(),
			WaitForBootstrapCompletion: true,
		}
		return shardchain.NewEpochStartTrigger(argEpochStart)
	}

	if shardCoordinator.SelfId() == core.MetachainShardId {
		genesisHeader := pcf.data.Blockchain().GetGenesisHeader()
		if check.IfNil(genesisHeader) {
			return nil, errorsMx.ErrGenesisBlockNotInitialized
		}

		genesisTime := common.GetGenesisStartTimeFromUnixTimestamp(pcf.coreData.GenesisNodesSetup().GetStartTime(), pcf.coreData.EnableEpochsHandler())
		argEpochStart := &metachain.ArgsNewMetaEpochStartTrigger{
			GenesisTime:            genesisTime,
			Settings:               &pcf.config.EpochStartConfig,
			Epoch:                  pcf.bootstrapComponents.EpochBootstrapParams().Epoch(),
			EpochStartRound:        genesisHeader.GetRound(),
			EpochStartNotifier:     pcf.coreData.EpochStartNotifierWithConfirm(),
			Storage:                pcf.data.StorageService(),
			Marshalizer:            pcf.coreData.InternalMarshalizer(),
			Hasher:                 pcf.coreData.Hasher(),
			AppStatusHandler:       pcf.statusCoreComponents.AppStatusHandler(),
			DataPool:               pcf.data.Datapool(),
			ChainParametersHandler: pcf.coreData.ChainParametersHandler(),
		}

		return metachain.NewEpochStartTrigger(argEpochStart)
	}

	return nil, errors.New("error creating new start of epoch trigger because of invalid shard id")
}

func (pcf *processComponentsFactory) generateGenesisHeadersAndApplyInitialBalances() (map[uint32]data.HeaderHandler, map[uint32]*genesis.IndexingData, error) {
	genesisVmConfig := pcf.config.VirtualMachine.Execution
	conversionBase := 10
	genesisNodePrice, ok := big.NewInt(0).SetString(pcf.systemSCConfig.StakingSystemSCConfig.GenesisNodePrice, conversionBase)
	if !ok {
		return nil, nil, errors.New("invalid genesis node price")
	}

	arg := processGenesis.ArgsGenesisBlockCreator{
		GenesisTime:             uint64(pcf.coreData.GenesisNodesSetup().GetStartTime()),
		StartEpochNum:           pcf.bootstrapComponents.EpochBootstrapParams().Epoch(),
		Data:                    pcf.data,
		Core:                    pcf.coreData,
		Accounts:                pcf.state.AccountsAdapter(),
		AccountsProposal:        pcf.state.AccountsAdapterProposal(),
		ValidatorAccounts:       pcf.state.PeerAccounts(),
		InitialNodesSetup:       pcf.coreData.GenesisNodesSetup(),
		Economics:               pcf.coreData.EconomicsData(),
		ShardCoordinator:        pcf.bootstrapComponents.ShardCoordinator(),
		AccountsParser:          pcf.accountsParser,
		SmartContractParser:     pcf.smartContractParser,
		GasSchedule:             pcf.gasSchedule,
		TxLogsProcessor:         pcf.txLogsProcessor,
		VirtualMachineConfig:    genesisVmConfig,
		HardForkConfig:          pcf.config.Hardfork,
		TrieStorageManagers:     pcf.state.TrieStorageManagers(),
		SystemSCConfig:          *pcf.systemSCConfig,
		RoundConfig:             pcf.roundConfig,
		EpochConfig:             pcf.epochConfig,
		FeeSettings:             pcf.economicsConfig.FeeSettings,
		HeaderVersionConfigs:    pcf.config.Versions,
		BlockSignKeyGen:         pcf.crypto.BlockSignKeyGen(),
		HistoryRepository:       pcf.historyRepo,
		GenesisNodePrice:        genesisNodePrice,
		GenesisString:           pcf.config.GeneralSettings.GenesisString,
		TxExecutionOrderHandler: pcf.txExecutionOrderHandler,
		GenesisEpoch:            pcf.config.EpochStartConfig.GenesisEpoch,
		GenesisNonce:            pcf.genesisNonce,
		GenesisRound:            pcf.genesisRound,
		TxCacheSelectionConfig:  pcf.config.TxCacheSelection,
	}

	pcf.setInitialProgrammeGenesisData(&arg)
	gbc, err := processGenesis.NewGenesisBlockCreator(arg)
	if err != nil {
		return nil, nil, err
	}
	pcf.importHandler = gbc.ImportHandler()

	genesisBlocks, err := gbc.CreateGenesisBlocks()
	if err != nil {
		return nil, nil, err
	}
	indexingData := gbc.GetIndexingData()

	return genesisBlocks, indexingData, nil
}

func (pcf *processComponentsFactory) indexAndReturnGenesisAccounts() (map[string]*alteredAccount.AlteredAccount, error) {
	if !pcf.statusComponents.OutportHandler().HasDrivers() {
		return map[string]*alteredAccount.AlteredAccount{}, nil
	}

	rootHash, err := pcf.state.AccountsAdapter().RootHash()
	if err != nil {
		return map[string]*alteredAccount.AlteredAccount{}, err
	}

	leavesChannels := &common.TrieIteratorChannels{
		LeavesChan: make(chan core.KeyValueHolder, common.TrieLeavesChannelDefaultCapacity),
		ErrChan:    errChan.NewErrChanWrapper(),
	}
	err = pcf.state.AccountsAdapter().GetAllLeaves(leavesChannels, context.Background(), rootHash, parsers.NewMainTrieLeafParser())
	if err != nil {
		return map[string]*alteredAccount.AlteredAccount{}, err
	}

	genesisAccounts := make(map[string]*alteredAccount.AlteredAccount, 0)
	for leaf := range leavesChannels.LeavesChan {
		userAccount, errUnmarshal := pcf.unmarshalUserAccount(leaf.Value())
		if errUnmarshal != nil {
			log.Debug("cannot unmarshal genesis user account. it may be a code leaf", "error", errUnmarshal)
			continue
		}

		encodedAddress, errEncode := pcf.coreData.AddressPubKeyConverter().Encode(userAccount.GetAddress())
		if errEncode != nil {
			return map[string]*alteredAccount.AlteredAccount{}, errEncode
		}

		genesisAccounts[encodedAddress] = &alteredAccount.AlteredAccount{
			AdditionalData: &alteredAccount.AdditionalAccountData{
				BalanceChanged: true,
			},
			Address: encodedAddress,
			Balance: userAccount.GetBalance().String(),
			Nonce:   userAccount.GetNonce(),
			Tokens:  nil,
		}
	}

	err = leavesChannels.ErrChan.ReadFromChanNonBlocking()
	if err != nil {
		return map[string]*alteredAccount.AlteredAccount{}, err
	}

	shardID := pcf.bootstrapComponents.ShardCoordinator().SelfId()

	blockTimestamp := uint64(pcf.coreData.GenesisNodesSetup().GetStartTime())

	timestampMs := blockTimestamp
	if !pcf.coreData.EnableEpochsHandler().IsFlagEnabledInEpoch(common.SupernovaFlag, 0) {
		timestampMs = common.ConvertTimeStampSecToMs(blockTimestamp)
	}

	pcf.statusComponents.OutportHandler().SaveAccounts(&outport.Accounts{
		ShardID:          shardID,
		BlockTimestamp:   blockTimestamp,
		AlteredAccounts:  genesisAccounts,
		BlockTimestampMs: timestampMs,
	})
	return genesisAccounts, nil
}

func (pcf *processComponentsFactory) unmarshalUserAccount(userAccountsBytes []byte) (*accounts.UserAccountData, error) {
	userAccount := &accounts.UserAccountData{}
	err := pcf.coreData.InternalMarshalizer().Unmarshal(userAccount, userAccountsBytes)
	if err != nil {
		return nil, err
	}

	return userAccount, nil
}

func (pcf *processComponentsFactory) setGenesisHeader(genesisBlocks map[uint32]data.HeaderHandler) error {
	genesisBlock, ok := genesisBlocks[pcf.bootstrapComponents.ShardCoordinator().SelfId()]
	if !ok {
		return errors.New("genesis block does not exist")
	}

	return pcf.data.Blockchain().SetGenesisHeader(genesisBlock)
}

func (pcf *processComponentsFactory) prepareGenesisBlock(
	genesisBlocks map[uint32]data.HeaderHandler,
) error {
	genesisBlock, ok := genesisBlocks[pcf.bootstrapComponents.ShardCoordinator().SelfId()]
	if !ok {
		return errors.New("genesis block does not exist")
	}

	genesisBlockHash, err := core.CalculateHash(pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), genesisBlock)
	if err != nil {
		return err
	}

	err = pcf.data.Blockchain().SetGenesisHeader(genesisBlock)
	if err != nil {
		return err
	}

	pcf.data.Blockchain().SetGenesisHeaderHash(genesisBlockHash)
	if pcf.drwaInitialProgrammeStartup != nil && pcf.drwaInitialProgrammeStartup.Persisted {
		// Persisted DRWA startup enters here after the later-epoch identity
		// check. The native genesis creator supplied an in-memory bootstrap
		// header. Preserve the original header and nonce index on disk.
		return nil
	}

	nonceToByteSlice := pcf.coreData.Uint64ByteSliceConverter().ToByteSlice(genesisBlock.GetNonce())

	return pcf.saveGenesisHeaderToStorage(genesisBlock, genesisBlockHash, nonceToByteSlice)
}

func (pcf *processComponentsFactory) saveGenesisHeaderToStorage(
	genesisBlock data.HeaderHandler,
	genesisBlockHash []byte,
	nonceToByteSlice []byte,
) error {
	marshalledBlock, err := pcf.coreData.InternalMarshalizer().Marshal(genesisBlock)
	if err != nil {
		return err
	}

	if pcf.bootstrapComponents.ShardCoordinator().SelfId() == core.MetachainShardId {
		pcf.saveMetaBlock(genesisBlockHash, marshalledBlock, nonceToByteSlice)
	} else {
		pcf.saveShardBlock(genesisBlockHash, marshalledBlock, nonceToByteSlice, genesisBlock.GetShardID())
	}

	return nil
}

func (pcf *processComponentsFactory) saveMetaBlock(genesisBlockHash []byte, marshalledBlock []byte, nonceToByteSlice []byte) {
	errNotCritical := pcf.data.StorageService().Put(dataRetriever.MetaBlockUnit, genesisBlockHash, marshalledBlock)
	if errNotCritical != nil {
		log.Error("error storing genesis metablock", "error", errNotCritical.Error())
	}
	errNotCritical = pcf.data.StorageService().Put(dataRetriever.MetaHdrNonceHashDataUnit, nonceToByteSlice, genesisBlockHash)
	if errNotCritical != nil {
		log.Error("error storing genesis metablock (nonce-hash)", "error", errNotCritical.Error())
	}
}

func (pcf *processComponentsFactory) saveShardBlock(genesisBlockHash []byte, marshalledBlock []byte, nonceToByteSlice []byte, shardID uint32) {
	errNotCritical := pcf.data.StorageService().Put(dataRetriever.BlockHeaderUnit, genesisBlockHash, marshalledBlock)
	if errNotCritical != nil {
		log.Error("error storing genesis shardblock", "error", errNotCritical.Error())
	}

	hdrNonceHashDataUnit := dataRetriever.GetHdrNonceHashDataUnit(shardID)
	errNotCritical = pcf.data.StorageService().Put(hdrNonceHashDataUnit, nonceToByteSlice, genesisBlockHash)
	if errNotCritical != nil {
		log.Error("error storing genesis shard header (nonce-hash)", "error", errNotCritical.Error())
	}
}

func getGenesisBlockForShard(miniBlocks []*dataBlock.MiniBlock, shardId uint32) *dataBlock.Body {
	var indexMiniBlocks = make([]*dataBlock.MiniBlock, 0)

	for _, miniBlock := range miniBlocks {
		if miniBlock.GetSenderShardID() == shardId ||
			miniBlock.GetReceiverShardID() == shardId {
			indexMiniBlocks = append(indexMiniBlocks, miniBlock)
		}
	}

	genesisMiniBlocks := &dataBlock.Body{
		MiniBlocks: indexMiniBlocks,
	}

	return genesisMiniBlocks
}

func getGenesisIntraShardMiniblocks(miniBlocks []*dataBlock.MiniBlock) []*dataBlock.MiniBlock {
	intraShardMiniBlocks := make([]*dataBlock.MiniBlock, 0)

	for _, miniBlock := range miniBlocks {
		if miniBlock.GetReceiverShardID() == miniBlock.GetSenderShardID() {
			intraShardMiniBlocks = append(intraShardMiniBlocks, miniBlock)
		}
	}

	return intraShardMiniBlocks
}

func (pcf *processComponentsFactory) createGenesisMiniBlockHandlers(miniBlocks []*dataBlock.MiniBlock) ([]data.MiniBlockHeaderHandler, error) {
	miniBlockHeaderHandlers := make([]data.MiniBlockHeaderHandler, len(miniBlocks))

	for i := 0; i < len(miniBlocks); i++ {
		txCount := len(miniBlocks[i].GetTxHashes())

		miniBlockHash, err := core.CalculateHash(pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), miniBlocks[i])
		if err != nil {
			return nil, err
		}

		miniBlockHeader := &dataBlock.MiniBlockHeader{
			Hash:            miniBlockHash,
			SenderShardID:   miniBlocks[i].GetSenderShardID(),
			ReceiverShardID: miniBlocks[i].GetReceiverShardID(),
			TxCount:         uint32(txCount),
			Type:            miniBlocks[i].GetType(),
		}

		err = miniBlockHeader.SetProcessingType(int32(dataBlock.Normal))
		if err != nil {
			return nil, err
		}
		err = miniBlockHeader.SetConstructionState(int32(dataBlock.Final))
		if err != nil {
			return nil, err
		}

		miniBlockHeaderHandlers[i] = miniBlockHeader
	}

	return miniBlockHeaderHandlers, nil
}

func (pcf *processComponentsFactory) indexGenesisBlocks(
	genesisBlocks map[uint32]data.HeaderHandler,
	initialIndexingData map[uint32]*genesis.IndexingData,
	alteredAccounts map[string]*alteredAccount.AlteredAccount,
) error {
	currentShardID := pcf.bootstrapComponents.ShardCoordinator().SelfId()
	originalGenesisBlockHeader := genesisBlocks[currentShardID]
	genesisBlockHeader := originalGenesisBlockHeader.ShallowClone()

	genesisBlockHash, err := core.CalculateHash(pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), genesisBlockHeader)
	if err != nil {
		return err
	}

	miniBlocks, txsPoolPerShard, errGenerate := pcf.accountsParser.GenerateInitialTransactions(pcf.bootstrapComponents.ShardCoordinator(), initialIndexingData)
	if errGenerate != nil {
		return errGenerate
	}

	intraShardMiniBlocks := getGenesisIntraShardMiniblocks(miniBlocks)
	genesisBody := getGenesisBlockForShard(miniBlocks, currentShardID)

	if pcf.statusComponents.OutportHandler().HasDrivers() {
		log.Info("indexGenesisBlocks(): indexer.SaveBlock", "hash", genesisBlockHash)

		// manually add the genesis minting address as it is not exist in the trie
		genesisAddress := pcf.accountsParser.GenesisMintingAddress()

		alteredAccounts[genesisAddress] = &alteredAccount.AlteredAccount{
			Address: genesisAddress,
			Balance: "0",
		}

		_ = genesisBlockHeader.SetTxCount(uint32(len(txsPoolPerShard[currentShardID].Transactions)))

		arg := &outport.OutportBlockWithHeaderAndBody{
			OutportBlock: &outport.OutportBlock{
				ShardID:   currentShardID,
				BlockData: nil, // this will be filled by outport handler
				HeaderGasConsumption: &outport.HeaderGasConsumption{
					GasProvided:    0,
					GasRefunded:    0,
					GasPenalized:   0,
					MaxGasPerBlock: pcf.coreData.EconomicsData().MaxGasLimitPerBlock(currentShardID),
				},
				TransactionPool: txsPoolPerShard[currentShardID],
				AlteredAccounts: alteredAccounts,
			},
			HeaderDataWithBody: &outport.HeaderDataWithBody{
				Body:       genesisBody,
				Header:     genesisBlockHeader,
				HeaderHash: genesisBlockHash,
			},
		}
		errOutport := pcf.statusComponents.OutportHandler().SaveBlock(arg)
		if errOutport != nil {
			log.Error("indexGenesisBlocks.outportHandler.SaveBlock cannot save block", "error", errOutport)
		}
	}

	log.Info("indexGenesisBlocks(): historyRepo.RecordBlock", "shardID", currentShardID, "hash", genesisBlockHash)
	if txsPoolPerShard[currentShardID] != nil {
		err = pcf.historyRepo.RecordBlock(
			genesisBlockHash,
			originalGenesisBlockHeader,
			genesisBody,
			wrapSCRsInfo(txsPoolPerShard[currentShardID].SmartContractResults),
			wrapReceipts(txsPoolPerShard[currentShardID].Receipts),
			intraShardMiniBlocks,
			wrapLogs(txsPoolPerShard[currentShardID].Logs))
		if err != nil {
			return err
		}
	}

	err = pcf.saveGenesisMiniBlocksToStorage(miniBlocks)
	if err != nil {
		return err
	}

	if txsPoolPerShard[currentShardID] != nil {
		err = pcf.saveGenesisTxsToStorage(wrapTxsInfo(txsPoolPerShard[currentShardID].Transactions))
		if err != nil {
			return err
		}
	}

	nonceByHashDataUnit := dataRetriever.GetHdrNonceHashDataUnit(currentShardID)
	nonceAsBytes := pcf.coreData.Uint64ByteSliceConverter().ToByteSlice(genesisBlockHeader.GetNonce())
	err = pcf.data.StorageService().Put(nonceByHashDataUnit, nonceAsBytes, genesisBlockHash)
	if err != nil {
		return err
	}

	return pcf.saveAlteredGenesisHeaderToStorage(
		genesisBlockHeader,
		genesisBlockHash,
		genesisBody,
		intraShardMiniBlocks,
		txsPoolPerShard)
}

func (pcf *processComponentsFactory) saveAlteredGenesisHeaderToStorage(
	genesisBlockHeader data.HeaderHandler,
	genesisBlockHash []byte,
	genesisBody *dataBlock.Body,
	intraShardMiniBlocks []*dataBlock.MiniBlock,
	txsPoolPerShard map[uint32]*outport.TransactionPool,
) error {
	currentShardId := pcf.bootstrapComponents.ShardCoordinator().SelfId()

	genesisMiniBlockHeaderHandlers, err := pcf.createGenesisMiniBlockHandlers(genesisBody.GetMiniBlocks())
	if err != nil {
		return err
	}

	nonceAsBytes := pcf.coreData.Uint64ByteSliceConverter().ToByteSlice(genesisBlockHeader.GetNonce())
	nonceAsBytes = append(nonceAsBytes, []byte(common.GenesisStorageSuffix)...)
	err = genesisBlockHeader.SetMiniBlockHeaderHandlers(genesisMiniBlockHeaderHandlers)
	if err != nil {
		return err
	}

	genesisBlockHash = append(genesisBlockHash, []byte(common.GenesisStorageSuffix)...)
	err = pcf.saveGenesisHeaderToStorage(genesisBlockHeader, genesisBlockHash, nonceAsBytes)
	if err != nil {
		return err
	}

	if txsPoolPerShard[currentShardId] != nil {
		err = pcf.historyRepo.RecordBlock(
			genesisBlockHash,
			genesisBlockHeader,
			genesisBody,
			wrapSCRsInfo(txsPoolPerShard[currentShardId].SmartContractResults),
			wrapReceipts(txsPoolPerShard[currentShardId].Receipts),
			intraShardMiniBlocks,
			wrapLogs(txsPoolPerShard[currentShardId].Logs))
		if err != nil {
			return err
		}
	}

	return nil
}

func (pcf *processComponentsFactory) saveGenesisTxsToStorage(txs map[string]data.TransactionHandler) error {
	for txHash, tx := range txs {
		marshalledTx, err := pcf.coreData.InternalMarshalizer().Marshal(tx)
		if err != nil {
			return err
		}

		err = pcf.data.StorageService().Put(dataRetriever.TransactionUnit, []byte(txHash), marshalledTx)
		if err != nil {
			return err
		}
	}

	return nil
}

func (pcf *processComponentsFactory) saveGenesisMiniBlocksToStorage(miniBlocks []*dataBlock.MiniBlock) error {
	for _, miniBlock := range miniBlocks {
		marshalizedMiniBlock, err := pcf.coreData.InternalMarshalizer().Marshal(miniBlock)
		if err != nil {
			return err
		}

		miniBlockHash, err := core.CalculateHash(pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), miniBlock)
		if err != nil {
			return err
		}

		err = pcf.data.StorageService().Put(dataRetriever.MiniBlockUnit, miniBlockHash, marshalizedMiniBlock)
		if err != nil {
			return err
		}
	}

	return nil
}

func (pcf *processComponentsFactory) newBlockTracker(
	headerValidator process.HeaderConstructionValidator,
	requestHandler process.RequestHandler,
	genesisBlocks map[uint32]data.HeaderHandler,
) (process.BlockTracker, error) {
	shardCoordinator := pcf.bootstrapComponents.ShardCoordinator()
	argBaseTracker := track.ArgBaseTracker{
		StartupWork:                   pcf.drwaCaptureWork(),
		Hasher:                        pcf.coreData.Hasher(),
		HeaderValidator:               headerValidator,
		Marshalizer:                   pcf.coreData.InternalMarshalizer(),
		RequestHandler:                requestHandler,
		RoundHandler:                  pcf.coreData.RoundHandler(),
		ShardCoordinator:              shardCoordinator,
		Store:                         pcf.data.StorageService(),
		StartHeaders:                  genesisBlocks,
		PoolsHolder:                   pcf.data.Datapool(),
		WhitelistHandler:              pcf.whiteListHandler,
		FeeHandler:                    pcf.coreData.EconomicsData(),
		EnableEpochsHandler:           pcf.coreData.EnableEpochsHandler(),
		EnableRoundsHandler:           pcf.coreData.EnableRoundsHandler(),
		ProofsPool:                    pcf.data.Datapool().Proofs(),
		IsImportDBMode:                pcf.importDBConfig.IsImportDBMode,
		EpochChangeGracePeriodHandler: pcf.coreData.EpochChangeGracePeriodHandler(),
		ProcessConfigsHandler:         pcf.coreData.ProcessConfigsHandler(),
	}

	if shardCoordinator.SelfId() < shardCoordinator.NumberOfShards() {
		arguments := track.ArgShardTracker{
			ArgBaseTracker: argBaseTracker,
		}

		return track.NewShardBlockTrack(arguments)
	}

	if shardCoordinator.SelfId() == core.MetachainShardId {
		arguments := track.ArgMetaTracker{
			ArgBaseTracker: argBaseTracker,
		}

		return track.NewMetaBlockTrack(arguments)
	}

	return nil, errors.New("could not create block tracker")
}

// -- Resolvers container Factory begin
func (pcf *processComponentsFactory) newResolverContainerFactory() (dataRetriever.ResolversContainerFactory, error) {

	if pcf.importDBConfig.IsImportDBMode {
		log.Debug("starting with disabled resolvers", "path", pcf.importDBConfig.ImportDBWorkingDir)
		return disabledResolversContainer.NewDisabledResolversContainerFactory(), nil
	}

	payloadValidator, err := validator.NewPeerAuthenticationPayloadValidator(pcf.config.HeartbeatV2.PeerAuthenticationTimeBetweenSendsInSec)
	if err != nil {
		return nil, err
	}

	if pcf.bootstrapComponents.ShardCoordinator().SelfId() < pcf.bootstrapComponents.ShardCoordinator().NumberOfShards() {
		return pcf.newShardResolverContainerFactory(payloadValidator)
	}
	if pcf.bootstrapComponents.ShardCoordinator().SelfId() == core.MetachainShardId {
		return pcf.newMetaResolverContainerFactory(payloadValidator)
	}

	return nil, errors.New("could not create interceptor and resolver container factory")
}

func (pcf *processComponentsFactory) newShardResolverContainerFactory(
	payloadValidator process.PeerAuthenticationPayloadValidator,
) (dataRetriever.ResolversContainerFactory, error) {

	dataPacker, err := partitioning.NewSimpleDataPacker(pcf.coreData.InternalMarshalizer())
	if err != nil {
		return nil, err
	}

	resolversContainerFactoryArgs := resolverscontainer.FactoryArgs{
		ShardCoordinator:                pcf.bootstrapComponents.ShardCoordinator(),
		MainMessenger:                   pcf.captureMessenger(pcf.network.NetworkMessenger()),
		FullArchiveMessenger:            pcf.captureMessenger(pcf.network.FullArchiveNetworkMessenger()),
		Store:                           pcf.data.StorageService(),
		Marshalizer:                     pcf.coreData.InternalMarshalizer(),
		DataPools:                       pcf.data.Datapool(),
		Uint64ByteSliceConverter:        pcf.coreData.Uint64ByteSliceConverter(),
		DataPacker:                      dataPacker,
		TriesContainer:                  pcf.state.TriesContainer(),
		SizeCheckDelta:                  pcf.config.Marshalizer.SizeCheckDelta,
		InputAntifloodHandler:           pcf.network.InputAntiFloodHandler(),
		OutputAntifloodHandler:          pcf.network.OutputAntiFloodHandler(),
		IsFullHistoryNode:               pcf.prefConfigs.Preferences.FullArchive,
		MainPreferredPeersHolder:        pcf.network.PreferredPeersHolderHandler(),
		FullArchivePreferredPeersHolder: pcf.network.FullArchivePreferredPeersHolderHandler(),
		PayloadValidator:                payloadValidator,
		AntifloodConfigsHandler:         pcf.coreData.AntifloodConfigsHandler(),
	}
	resolversContainerFactory, err := resolverscontainer.NewShardResolversContainerFactory(resolversContainerFactoryArgs)
	if err != nil {
		return nil, err
	}

	return resolversContainerFactory, nil
}

func (pcf *processComponentsFactory) newMetaResolverContainerFactory(
	payloadValidator process.PeerAuthenticationPayloadValidator,
) (dataRetriever.ResolversContainerFactory, error) {

	dataPacker, err := partitioning.NewSimpleDataPacker(pcf.coreData.InternalMarshalizer())
	if err != nil {
		return nil, err
	}

	resolversContainerFactoryArgs := resolverscontainer.FactoryArgs{
		ShardCoordinator:                pcf.bootstrapComponents.ShardCoordinator(),
		MainMessenger:                   pcf.captureMessenger(pcf.network.NetworkMessenger()),
		FullArchiveMessenger:            pcf.captureMessenger(pcf.network.FullArchiveNetworkMessenger()),
		Store:                           pcf.data.StorageService(),
		Marshalizer:                     pcf.coreData.InternalMarshalizer(),
		DataPools:                       pcf.data.Datapool(),
		Uint64ByteSliceConverter:        pcf.coreData.Uint64ByteSliceConverter(),
		DataPacker:                      dataPacker,
		TriesContainer:                  pcf.state.TriesContainer(),
		SizeCheckDelta:                  pcf.config.Marshalizer.SizeCheckDelta,
		InputAntifloodHandler:           pcf.network.InputAntiFloodHandler(),
		OutputAntifloodHandler:          pcf.network.OutputAntiFloodHandler(),
		IsFullHistoryNode:               pcf.prefConfigs.Preferences.FullArchive,
		MainPreferredPeersHolder:        pcf.network.PreferredPeersHolderHandler(),
		FullArchivePreferredPeersHolder: pcf.network.FullArchivePreferredPeersHolderHandler(),
		PayloadValidator:                payloadValidator,
		AntifloodConfigsHandler:         pcf.coreData.AntifloodConfigsHandler(),
	}

	return resolverscontainer.NewMetaResolversContainerFactory(resolversContainerFactoryArgs)
}

func (pcf *processComponentsFactory) newRequestersContainerFactory(
	currentEpochProvider dataRetriever.CurrentNetworkEpochProviderHandler,
) (dataRetriever.RequestersContainerFactory, error) {

	if pcf.importDBConfig.IsImportDBMode {
		log.Debug("starting with storage requesters", "path", pcf.importDBConfig.ImportDBWorkingDir)
		return pcf.newStorageRequesters()
	}

	shardCoordinator := pcf.bootstrapComponents.ShardCoordinator()
	requestersContainerFactoryArgs := requesterscontainer.FactoryArgs{
		RequesterConfig:                 pcf.config.Requesters,
		ShardCoordinator:                shardCoordinator,
		MainMessenger:                   pcf.network.NetworkMessenger(),
		FullArchiveMessenger:            pcf.network.FullArchiveNetworkMessenger(),
		Marshaller:                      pcf.coreData.InternalMarshalizer(),
		Uint64ByteSliceConverter:        pcf.coreData.Uint64ByteSliceConverter(),
		OutputAntifloodHandler:          pcf.network.OutputAntiFloodHandler(),
		CurrentNetworkEpochProvider:     currentEpochProvider,
		MainPreferredPeersHolder:        pcf.network.PreferredPeersHolderHandler(),
		FullArchivePreferredPeersHolder: pcf.network.FullArchivePreferredPeersHolderHandler(),
		PeersRatingHandler:              pcf.network.PeersRatingHandler(),
		SizeCheckDelta:                  pcf.config.Marshalizer.SizeCheckDelta,
		EnableEpochsHandler:             pcf.coreData.EnableEpochsHandler(),
	}

	if shardCoordinator.SelfId() < shardCoordinator.NumberOfShards() {
		return requesterscontainer.NewShardRequestersContainerFactory(requestersContainerFactoryArgs)
	}
	if shardCoordinator.SelfId() == core.MetachainShardId {
		return requesterscontainer.NewMetaRequestersContainerFactory(requestersContainerFactoryArgs)
	}

	return nil, errors.New("could not create requester container factory")
}

func (pcf *processComponentsFactory) newInterceptorContainerFactory(
	headerSigVerifier process.InterceptedHeaderSigVerifier,
	headerIntegrityVerifier nodeFactory.HeaderIntegrityVerifierHandler,
	validityAttester process.ValidityAttester,
	epochStartTrigger process.EpochStartTriggerHandler,
	requestHandler process.RequestHandler,
	mainPeerShardMapper *networksharding.PeerShardMapper,
	fullArchivePeerShardMapper *networksharding.PeerShardMapper,
	hardforkTrigger factory.HardforkTrigger,
) (process.InterceptorsContainerFactory, process.TimeCacher, error) {
	nodeOperationMode := common.NormalOperation
	if pcf.prefConfigs.Preferences.FullArchive {
		nodeOperationMode = common.FullArchiveMode
	}

	shardCoordinator := pcf.bootstrapComponents.ShardCoordinator()
	if shardCoordinator.SelfId() < shardCoordinator.NumberOfShards() {
		return pcf.newShardInterceptorContainerFactory(
			headerSigVerifier,
			headerIntegrityVerifier,
			validityAttester,
			epochStartTrigger,
			requestHandler,
			mainPeerShardMapper,
			fullArchivePeerShardMapper,
			hardforkTrigger,
			nodeOperationMode,
		)
	}
	if shardCoordinator.SelfId() == core.MetachainShardId {
		return pcf.newMetaInterceptorContainerFactory(
			headerSigVerifier,
			headerIntegrityVerifier,
			validityAttester,
			epochStartTrigger,
			requestHandler,
			mainPeerShardMapper,
			fullArchivePeerShardMapper,
			hardforkTrigger,
			nodeOperationMode,
		)
	}

	return nil, nil, errors.New("could not create interceptor container factory")
}

func (pcf *processComponentsFactory) newStorageRequesters() (dataRetriever.RequestersContainerFactory, error) {
	pathManager, err := storageFactory.CreatePathManager(
		storageFactory.ArgCreatePathManager{
			WorkingDir: pcf.importDBConfig.ImportDBWorkingDir,
			ChainID:    pcf.coreData.ChainID(),
		},
	)
	if err != nil {
		return nil, err
	}

	manualEpochStartNotifier := notifier.NewManualEpochStartNotifier()
	defer func() {
		// we need to call this after we wired all the notified components
		if pcf.importDBConfig.IsImportDBMode {
			manualEpochStartNotifier.NewEpoch(pcf.bootstrapComponents.EpochBootstrapParams().Epoch() + 1)
		}
	}()

	storageServiceCreator, err := storageFactory.NewStorageServiceFactory(
		storageFactory.StorageServiceFactoryArgs{
			Config:                        pcf.config,
			PrefsConfig:                   pcf.prefConfigs.Preferences,
			ShardCoordinator:              pcf.bootstrapComponents.ShardCoordinator(),
			PathManager:                   pathManager,
			EpochStartNotifier:            manualEpochStartNotifier,
			NodeTypeProvider:              pcf.coreData.NodeTypeProvider(),
			CurrentEpoch:                  pcf.bootstrapComponents.EpochBootstrapParams().Epoch(),
			StorageType:                   storageFactory.ImportDBStorageService,
			CreateTrieEpochRootHashStorer: false,
			NodeProcessingMode:            common.GetNodeProcessingMode(&pcf.importDBConfig),
			RepopulateTokensSupplies:      pcf.flagsConfig.RepopulateTokensSupplies,
			ManagedPeersHolder:            pcf.crypto.ManagedPeersHolder(),
			StateStatsHandler:             pcf.statusCoreComponents.StateStatsHandler(),
		},
	)
	if err != nil {
		return nil, err
	}

	if pcf.bootstrapComponents.ShardCoordinator().SelfId() == core.MetachainShardId {
		store, errStore := storageServiceCreator.CreateForMeta()
		if errStore != nil {
			return nil, errStore
		}

		return pcf.createStorageRequestersForMeta(
			store,
			manualEpochStartNotifier,
		)
	}

	store, err := storageServiceCreator.CreateForShard()
	if err != nil {
		return nil, err
	}

	return pcf.createStorageRequestersForShard(
		store,
		manualEpochStartNotifier,
	)
}

func (pcf *processComponentsFactory) createStorageRequestersForMeta(
	store dataRetriever.StorageService,
	manualEpochStartNotifier dataRetriever.ManualEpochStartNotifier,
) (dataRetriever.RequestersContainerFactory, error) {
	dataPacker, err := partitioning.NewSimpleDataPacker(pcf.coreData.InternalMarshalizer())
	if err != nil {
		return nil, err
	}

	requestersContainerFactoryArgs := storagerequesterscontainer.FactoryArgs{
		GeneralConfig:            pcf.config,
		ShardIDForTries:          pcf.importDBConfig.ImportDBTargetShardID,
		ChainID:                  pcf.coreData.ChainID(),
		WorkingDirectory:         pcf.importDBConfig.ImportDBWorkingDir,
		Hasher:                   pcf.coreData.Hasher(),
		ShardCoordinator:         pcf.bootstrapComponents.ShardCoordinator(),
		Messenger:                pcf.network.NetworkMessenger(),
		Store:                    store,
		Marshalizer:              pcf.coreData.InternalMarshalizer(),
		Uint64ByteSliceConverter: pcf.coreData.Uint64ByteSliceConverter(),
		DataPacker:               dataPacker,
		ManualEpochStartNotifier: manualEpochStartNotifier,
		ChanGracefullyClose:      pcf.coreData.ChanStopNodeProcess(),
		EnableEpochsHandler:      pcf.coreData.EnableEpochsHandler(),
		StateStatsHandler:        pcf.statusCoreComponents.StateStatsHandler(),
	}

	return storagerequesterscontainer.NewMetaRequestersContainerFactory(requestersContainerFactoryArgs)
}

func (pcf *processComponentsFactory) createStorageRequestersForShard(
	store dataRetriever.StorageService,
	manualEpochStartNotifier dataRetriever.ManualEpochStartNotifier,
) (dataRetriever.RequestersContainerFactory, error) {
	dataPacker, err := partitioning.NewSimpleDataPacker(pcf.coreData.InternalMarshalizer())
	if err != nil {
		return nil, err
	}

	requestersContainerFactoryArgs := storagerequesterscontainer.FactoryArgs{
		GeneralConfig:            pcf.config,
		ShardIDForTries:          pcf.importDBConfig.ImportDBTargetShardID,
		ChainID:                  pcf.coreData.ChainID(),
		WorkingDirectory:         pcf.importDBConfig.ImportDBWorkingDir,
		Hasher:                   pcf.coreData.Hasher(),
		ShardCoordinator:         pcf.bootstrapComponents.ShardCoordinator(),
		Messenger:                pcf.network.NetworkMessenger(),
		Store:                    store,
		Marshalizer:              pcf.coreData.InternalMarshalizer(),
		Uint64ByteSliceConverter: pcf.coreData.Uint64ByteSliceConverter(),
		DataPacker:               dataPacker,
		ManualEpochStartNotifier: manualEpochStartNotifier,
		ChanGracefullyClose:      pcf.coreData.ChanStopNodeProcess(),
		EnableEpochsHandler:      pcf.coreData.EnableEpochsHandler(),
		StateStatsHandler:        pcf.statusCoreComponents.StateStatsHandler(),
	}

	return storagerequesterscontainer.NewShardRequestersContainerFactory(requestersContainerFactoryArgs)
}

func (pcf *processComponentsFactory) newShardInterceptorContainerFactory(
	headerSigVerifier process.InterceptedHeaderSigVerifier,
	headerIntegrityVerifier nodeFactory.HeaderIntegrityVerifierHandler,
	validityAttester process.ValidityAttester,
	epochStartTrigger process.EpochStartTriggerHandler,
	requestHandler process.RequestHandler,
	mainPeerShardMapper *networksharding.PeerShardMapper,
	fullArchivePeerShardMapper *networksharding.PeerShardMapper,
	hardforkTrigger factory.HardforkTrigger,
	nodeOperationMode common.NodeOperation,
) (process.InterceptorsContainerFactory, process.TimeCacher, error) {
	headerBlackList := cache.NewTimeCache(timeSpanForBadHeaders)
	shardInterceptorsContainerFactoryArgs := interceptorscontainer.CommonInterceptorsContainerFactoryArgs{
		CoreComponents:                          pcf.coreData,
		CryptoComponents:                        pcf.crypto,
		Accounts:                                pcf.state.AccountsAdapterAPI(),
		ShardCoordinator:                        pcf.bootstrapComponents.ShardCoordinator(),
		NodesCoordinator:                        pcf.nodesCoordinator,
		MainMessenger:                           pcf.captureMessenger(pcf.network.NetworkMessenger()),
		FullArchiveMessenger:                    pcf.captureMessenger(pcf.network.FullArchiveNetworkMessenger()),
		Store:                                   pcf.data.StorageService(),
		DataPool:                                pcf.data.Datapool(),
		MaxTxNonceDeltaAllowed:                  pcf.config.TxCacheBounds.MaxTxNonceDeltaAllowed,
		TxFeeHandler:                            pcf.coreData.EconomicsData(),
		BlockBlackList:                          headerBlackList,
		HeaderSigVerifier:                       headerSigVerifier,
		HeaderIntegrityVerifier:                 headerIntegrityVerifier,
		ValidityAttester:                        validityAttester,
		EpochStartTrigger:                       epochStartTrigger,
		WhiteListHandler:                        pcf.whiteListHandler,
		WhiteListerVerifiedTxs:                  pcf.whiteListerVerifiedTxs,
		AntifloodHandler:                        pcf.network.InputAntiFloodHandler(),
		ArgumentsParser:                         smartContract.NewArgumentParser(),
		PreferredPeersHolder:                    pcf.network.PreferredPeersHolderHandler(),
		SizeCheckDelta:                          pcf.config.Marshalizer.SizeCheckDelta,
		RequestHandler:                          requestHandler,
		PeerSignatureHandler:                    pcf.crypto.PeerSignatureHandler(),
		SignaturesHandler:                       pcf.network.NetworkMessenger(),
		HeartbeatExpiryTimespanInSec:            pcf.config.HeartbeatV2.HeartbeatExpiryTimespanInSec,
		PeerAuthenticationTimeBetweenSendsInSec: pcf.config.HeartbeatV2.PeerAuthenticationTimeBetweenSendsInSec,
		MaxAllowedTrieNodeChunks:                pcf.config.Antiflood.MaxAllowedTrieNodeChunks,
		TrieNodeChunksInactivityTimeout:         time.Duration(pcf.config.Antiflood.TrieNodeChunksInactivityTimeoutInSec) * time.Second,
		MainPeerShardMapper:                     mainPeerShardMapper,
		FullArchivePeerShardMapper:              fullArchivePeerShardMapper,
		HardforkTrigger:                         hardforkTrigger,
		NodeOperationMode:                       nodeOperationMode,
		InterceptedDataVerifierFactory:          pcf.interceptedDataVerifierFactory,
		Config:                                  pcf.config,
	}

	// Refuse incomplete configured inputs before native construction, but
	// do not retain them yet: the native factory installs the final
	// size-check marshalizer into these same core components.
	if _, _, err := pcf.nativeValidationSourceInputs(shardInterceptorsContainerFactoryArgs); err != nil {
		return nil, nil, err
	}
	interceptorContainerFactory, err := interceptorscontainer.NewShardInterceptorsContainerFactory(shardInterceptorsContainerFactoryArgs)
	if err != nil {
		return nil, nil, err
	}
	// Capture the actual final native providers before Create starts
	// constructing interceptors and before the execution owner consumes them.
	if err = pcf.configureNativeValidationSource(shardInterceptorsContainerFactoryArgs); err != nil {
		return nil, nil, err
	}

	return interceptorContainerFactory, headerBlackList, nil
}

func (pcf *processComponentsFactory) newMetaInterceptorContainerFactory(
	headerSigVerifier process.InterceptedHeaderSigVerifier,
	headerIntegrityVerifier nodeFactory.HeaderIntegrityVerifierHandler,
	validityAttester process.ValidityAttester,
	epochStartTrigger process.EpochStartTriggerHandler,
	requestHandler process.RequestHandler,
	mainPeerShardMapper *networksharding.PeerShardMapper,
	fullArchivePeerShardMapper *networksharding.PeerShardMapper,
	hardforkTrigger factory.HardforkTrigger,
	nodeOperationMode common.NodeOperation,
) (process.InterceptorsContainerFactory, process.TimeCacher, error) {
	headerBlackList := cache.NewTimeCache(timeSpanForBadHeaders)
	metaInterceptorsContainerFactoryArgs := interceptorscontainer.CommonInterceptorsContainerFactoryArgs{
		CoreComponents:                          pcf.coreData,
		CryptoComponents:                        pcf.crypto,
		ShardCoordinator:                        pcf.bootstrapComponents.ShardCoordinator(),
		NodesCoordinator:                        pcf.nodesCoordinator,
		MainMessenger:                           pcf.captureMessenger(pcf.network.NetworkMessenger()),
		FullArchiveMessenger:                    pcf.captureMessenger(pcf.network.FullArchiveNetworkMessenger()),
		Store:                                   pcf.data.StorageService(),
		DataPool:                                pcf.data.Datapool(),
		Accounts:                                pcf.state.AccountsAdapterAPI(),
		MaxTxNonceDeltaAllowed:                  pcf.config.TxCacheBounds.MaxTxNonceDeltaAllowed,
		TxFeeHandler:                            pcf.coreData.EconomicsData(),
		BlockBlackList:                          headerBlackList,
		HeaderSigVerifier:                       headerSigVerifier,
		HeaderIntegrityVerifier:                 headerIntegrityVerifier,
		ValidityAttester:                        validityAttester,
		EpochStartTrigger:                       epochStartTrigger,
		WhiteListHandler:                        pcf.whiteListHandler,
		WhiteListerVerifiedTxs:                  pcf.whiteListerVerifiedTxs,
		AntifloodHandler:                        pcf.network.InputAntiFloodHandler(),
		ArgumentsParser:                         smartContract.NewArgumentParser(),
		SizeCheckDelta:                          pcf.config.Marshalizer.SizeCheckDelta,
		PreferredPeersHolder:                    pcf.network.PreferredPeersHolderHandler(),
		RequestHandler:                          requestHandler,
		PeerSignatureHandler:                    pcf.crypto.PeerSignatureHandler(),
		SignaturesHandler:                       pcf.network.NetworkMessenger(),
		HeartbeatExpiryTimespanInSec:            pcf.config.HeartbeatV2.HeartbeatExpiryTimespanInSec,
		PeerAuthenticationTimeBetweenSendsInSec: pcf.config.HeartbeatV2.PeerAuthenticationTimeBetweenSendsInSec,
		MaxAllowedTrieNodeChunks:                pcf.config.Antiflood.MaxAllowedTrieNodeChunks,
		TrieNodeChunksInactivityTimeout:         time.Duration(pcf.config.Antiflood.TrieNodeChunksInactivityTimeoutInSec) * time.Second,
		MainPeerShardMapper:                     mainPeerShardMapper,
		FullArchivePeerShardMapper:              fullArchivePeerShardMapper,
		HardforkTrigger:                         hardforkTrigger,
		NodeOperationMode:                       nodeOperationMode,
		InterceptedDataVerifierFactory:          pcf.interceptedDataVerifierFactory,
		Config:                                  pcf.config,
	}

	// Refuse incomplete configured inputs before native construction, but
	// do not retain them yet: the native factory installs the final
	// size-check marshalizer into these same core components.
	if _, _, err := pcf.nativeValidationSourceInputs(metaInterceptorsContainerFactoryArgs); err != nil {
		return nil, nil, err
	}
	interceptorContainerFactory, err := interceptorscontainer.NewMetaInterceptorsContainerFactory(metaInterceptorsContainerFactoryArgs)
	if err != nil {
		return nil, nil, err
	}
	// Capture the actual final native providers before Create starts
	// constructing interceptors and before the execution owner consumes them.
	if err = pcf.configureNativeValidationSource(metaInterceptorsContainerFactoryArgs); err != nil {
		return nil, nil, err
	}

	return interceptorContainerFactory, headerBlackList, nil
}

type nativeValidationSourcePool interface {
	ConfigureNativeValidationSource(*nativeValidation.NativeValidationSource) error
}

// nativeValidationSourceInputs validates the configured deployment's complete
// native providers without retaining or configuring the pool. The native
// interceptor constructor may finalize the marshalizer before any receipt is
// enabled, so the final source must be formed afterwards.
func (pcf *processComponentsFactory) nativeValidationSourceInputs(args interceptorscontainer.CommonInterceptorsContainerFactoryArgs) (nativeValidationSourcePool, *nativeValidation.NativeValidationSource, error) {
	if pcf.drwaDeploymentIdentity == nil {
		return nil, nil, nil
	}
	if check.IfNil(args.CoreComponents) || check.IfNil(args.CryptoComponents) || check.IfNil(args.DataPool) {
		return nil, nil, vm.ErrDRWAExecution
	}
	transactions := args.DataPool.Transactions()
	if check.IfNil(transactions) {
		return nil, nil, vm.ErrDRWAExecution
	}
	pool, ok := transactions.(nativeValidationSourcePool)
	if !ok {
		return nil, nil, vm.ErrDRWAExecution
	}
	source := &nativeValidation.NativeValidationSource{
		ProtoMarshalizer: args.CoreComponents.InternalMarshalizer(), SignMarshalizer: args.CoreComponents.TxMarshalizer(),
		Hasher: args.CoreComponents.Hasher(), TxSignHasher: args.CoreComponents.TxSignHasher(),
		KeyGen: args.CryptoComponents.TxSignKeyGen(), Signer: args.CryptoComponents.TxSingleSigner(),
		Converter: args.CoreComponents.AddressPubKeyConverter(), VersionChecker: args.CoreComponents.TxVersionChecker(),
		Coordinator: args.ShardCoordinator, FeeHandler: args.TxFeeHandler,
		VerifiedTransactions: args.WhiteListerVerifiedTxs, ArgsParser: args.ArgumentsParser,
		EnableEpochsHandler: args.CoreComponents.EnableEpochsHandler(), ChainID: args.CoreComponents.ChainID(),
	}
	// A node whose components lack one of these is refused here, at
	// construction, and executes no block. The lease's own check of the same
	// condition and the original transaction owner's identity checks remain.
	if err := source.CheckCompleteForLeaseAuthentication(); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", vm.ErrDRWAExecution, err)
	}
	return pool, source, nil
}

// configureNativeValidationSource forwards the final exact provider instances
// used by the actual interception factory. This runs once after the native
// constructor installs any size-check wrapper but before its Create phase.
func (pcf *processComponentsFactory) configureNativeValidationSource(args interceptorscontainer.CommonInterceptorsContainerFactoryArgs) error {
	pool, source, err := pcf.nativeValidationSourceInputs(args)
	if err != nil || source == nil {
		return err
	}
	if err = pool.ConfigureNativeValidationSource(source); err != nil {
		return err
	}
	retained := *source
	pcf.drwaNativeValidationSource = &retained
	return nil
}

func (pcf *processComponentsFactory) newForkDetector(
	headerBlackList process.TimeCacher,
	blockTracker process.BlockTracker,
) (process.ForkDetector, error) {
	roundExclusions, err := common.NewConfiguredRoundExclusionHandler(&pcf.config)
	if err != nil {
		return nil, err
	}
	shardCoordinator := pcf.bootstrapComponents.ShardCoordinator()
	if shardCoordinator.SelfId() < shardCoordinator.NumberOfShards() {
		return sync.NewShardForkDetector(
			pcf.coreData.RoundHandler(),
			headerBlackList,
			blockTracker,
			pcf.coreData.GenesisNodesSetup().GetStartTime(),
			pcf.coreData.SupernovaGenesisTime().UnixMilli(),
			pcf.coreData.EnableEpochsHandler(),
			pcf.coreData.EnableRoundsHandler(),
			pcf.data.Datapool().Proofs(),
			pcf.coreData.ChainParametersHandler(),
			pcf.coreData.ProcessConfigsHandler(),
			shardCoordinator.SelfId(),
			roundExclusions,
		)
	}
	if shardCoordinator.SelfId() == core.MetachainShardId {
		return sync.NewMetaForkDetector(
			pcf.coreData.RoundHandler(),
			headerBlackList,
			blockTracker,
			pcf.coreData.GenesisNodesSetup().GetStartTime(),
			pcf.coreData.SupernovaGenesisTime().UnixMilli(),
			pcf.coreData.EnableEpochsHandler(),
			pcf.coreData.EnableRoundsHandler(),
			pcf.data.Datapool().Proofs(),
			pcf.coreData.ChainParametersHandler(),
			pcf.coreData.ProcessConfigsHandler(),
			roundExclusions,
		)
	}

	return nil, errors.New("could not create fork detector")
}

// prepareNetworkShardingCollectorForMessenger will create the network sharding collector and apply it to the provided network messenger
func (pcf *processComponentsFactory) prepareNetworkShardingCollectorForMessenger(messenger p2p.Messenger) (*networksharding.PeerShardMapper, error) {
	networkShardingCollector, err := createNetworkShardingCollector(
		&pcf.config,
		pcf.nodesCoordinator,
		pcf.network.PreferredPeersHolderHandler(),
	)
	if err != nil {
		return nil, err
	}

	localID := pcf.network.NetworkMessenger().ID()
	networkShardingCollector.UpdatePeerIDInfo(localID, pcf.crypto.PublicKeyBytes(), pcf.bootstrapComponents.ShardCoordinator().SelfId())

	err = messenger.SetPeerShardResolver(networkShardingCollector)
	if err != nil {
		return nil, err
	}

	return networkShardingCollector, nil
}

func (pcf *processComponentsFactory) createExportFactoryHandler(
	headerValidator epochStart.HeaderValidator,
	requestHandler process.RequestHandler,
	resolversContainer dataRetriever.ResolversContainer,
	requestersContainer dataRetriever.RequestersContainer,
	mainInterceptorsContainer process.InterceptorsContainer,
	fullArchiveInterceptorsContainer process.InterceptorsContainer,
	headerSigVerifier process.InterceptedHeaderSigVerifier,
	blockTracker process.ValidityAttester,
) (update.ExportFactoryHandler, error) {

	hardforkConfig := pcf.config.Hardfork
	accountsDBs := make(map[state.AccountsDbIdentifier]state.AccountsAdapter)
	accountsDBs[state.UserAccountsState] = pcf.state.AccountsAdapter()
	accountsDBs[state.PeerAccountsState] = pcf.state.PeerAccounts()
	exportFolder := filepath.Join(pcf.flagsConfig.WorkingDir, hardforkConfig.ImportFolder)
	nodeOperationMode := common.NormalOperation
	if pcf.prefConfigs.Preferences.FullArchive {
		nodeOperationMode = common.FullArchiveMode
	}
	argsExporter := updateFactory.ArgsExporter{
		CoreComponents:                          pcf.coreData,
		CryptoComponents:                        pcf.crypto,
		StatusCoreComponents:                    pcf.statusCoreComponents,
		NetworkComponents:                       pcf.network,
		HeaderValidator:                         headerValidator,
		DataPool:                                pcf.data.Datapool(),
		StorageService:                          pcf.data.StorageService(),
		RequestHandler:                          requestHandler,
		ShardCoordinator:                        pcf.bootstrapComponents.ShardCoordinator(),
		ActiveAccountsDBs:                       accountsDBs,
		ExistingResolvers:                       resolversContainer,
		ExistingRequesters:                      requestersContainer,
		ExportFolder:                            exportFolder,
		ExportTriesStorageConfig:                hardforkConfig.ExportTriesStorageConfig,
		ExportStateStorageConfig:                hardforkConfig.ExportStateStorageConfig,
		ExportStateKeysConfig:                   hardforkConfig.ExportKeysStorageConfig,
		MaxTrieLevelInMemory:                    pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory,
		WhiteListHandler:                        pcf.whiteListHandler,
		WhiteListerVerifiedTxs:                  pcf.whiteListerVerifiedTxs,
		MainInterceptorsContainer:               mainInterceptorsContainer,
		FullArchiveInterceptorsContainer:        fullArchiveInterceptorsContainer,
		NodesCoordinator:                        pcf.nodesCoordinator,
		HeaderSigVerifier:                       headerSigVerifier,
		HeaderIntegrityVerifier:                 pcf.bootstrapComponents.HeaderIntegrityVerifier(),
		ValidityAttester:                        blockTracker,
		RoundHandler:                            pcf.coreData.RoundHandler(),
		InterceptorDebugConfig:                  pcf.config.Debug.InterceptorResolver,
		MaxHardCapForMissingNodes:               pcf.config.TrieSync.MaxHardCapForMissingNodes,
		NumConcurrentTrieSyncers:                pcf.config.TrieSync.NumConcurrentTrieSyncers,
		TrieSyncerVersion:                       pcf.config.TrieSync.TrieSyncerVersion,
		NodeOperationMode:                       nodeOperationMode,
		InterceptedDataVerifierFactory:          pcf.interceptedDataVerifierFactory,
		PeerAuthenticationTimeBetweenSendsInSec: pcf.config.HeartbeatV2.PeerAuthenticationTimeBetweenSendsInSec,
		Config:                                  pcf.config,
	}
	return updateFactory.NewExportHandlerFactory(argsExporter)
}

func (pcf *processComponentsFactory) createHardforkTrigger(epochStartTrigger update.EpochHandler) (factory.HardforkTrigger, error) {
	hardforkConfig := pcf.config.Hardfork
	selfPubKeyBytes := pcf.crypto.PublicKeyBytes()
	triggerPubKeyBytes, err := pcf.coreData.ValidatorPubKeyConverter().Decode(hardforkConfig.PublicKeyToListenFrom)
	if err != nil {
		return nil, fmt.Errorf("%w while decoding HardforkConfig.PublicKeyToListenFrom", err)
	}

	argTrigger := trigger.ArgHardforkTrigger{
		TriggerPubKeyBytes:        triggerPubKeyBytes,
		SelfPubKeyBytes:           selfPubKeyBytes,
		Enabled:                   hardforkConfig.EnableTrigger,
		EnabledAuthenticated:      hardforkConfig.EnableTriggerFromP2P,
		ArgumentParser:            smartContract.NewArgumentParser(),
		EpochProvider:             epochStartTrigger,
		ExportFactoryHandler:      &updateDisabled.ExportFactoryHandler{},
		ChanStopNodeProcess:       pcf.coreData.ChanStopNodeProcess(),
		EpochConfirmedNotifier:    pcf.coreData.EpochStartNotifierWithConfirm(),
		CloseAfterExportInMinutes: hardforkConfig.CloseAfterExportInMinutes,
		ImportStartHandler:        pcf.importStartHandler,
		RoundHandler:              pcf.coreData.RoundHandler(),
		EnableEpochsHandler:       pcf.coreData.EnableEpochsHandler(),
		EnableRoundsHandler:       pcf.coreData.EnableRoundsHandler(),
	}

	if pcf.drwaCaptureAttempt != nil {
		argTrigger.AcceptPeerTrigger = pcf.drwaCaptureAttempt.captureComplete.Load
	}
	return trigger.NewTrigger(argTrigger)
}

func createNetworkShardingCollector(
	config *config.Config,
	nodesCoordinator nodesCoordinator.NodesCoordinator,
	preferredPeersHolder factory.PreferredPeersHolderHandler,
) (*networksharding.PeerShardMapper, error) {

	cacheConfig := config.PublicKeyPeerId
	cachePkPid, err := createCache(cacheConfig)
	if err != nil {
		return nil, err
	}

	cacheConfig = config.PublicKeyShardId
	cachePkShardID, err := createCache(cacheConfig)
	if err != nil {
		return nil, err
	}

	cacheConfig = config.PeerIdShardId
	cachePidShardID, err := createCache(cacheConfig)
	if err != nil {
		return nil, err
	}

	arg := networksharding.ArgPeerShardMapper{
		PeerIdPkCache:         cachePkPid,
		FallbackPkShardCache:  cachePkShardID,
		FallbackPidShardCache: cachePidShardID,
		NodesCoordinator:      nodesCoordinator,
		PreferredPeersHolder:  preferredPeersHolder,
	}
	return networksharding.NewPeerShardMapper(arg)
}

func createCache(cacheConfig config.CacheConfig) (storage.Cacher, error) {
	return storageunit.NewCache(storageFactory.GetCacherFromConfig(cacheConfig))
}

func checkProcessComponentsArgs(args ProcessComponentsFactoryArgs) error {
	baseErrMessage := "error creating process components"
	if check.IfNil(args.AccountsParser) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilAccountsParser)
	}
	if check.IfNil(args.GasSchedule) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilGasSchedule)
	}
	if check.IfNil(args.Data) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilDataComponentsHolder)
	}
	if check.IfNil(args.Data.Blockchain()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilBlockChainHandler)
	}
	if check.IfNil(args.Data.Datapool()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilDataPoolsHolder)
	}
	if check.IfNil(args.Data.StorageService()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilStorageService)
	}
	if check.IfNil(args.CoreData) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilCoreComponentsHolder)
	}
	if check.IfNil(args.CoreData.EconomicsData()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilEconomicsData)
	}
	if check.IfNil(args.CoreData.GenesisNodesSetup()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilGenesisNodesSetupHandler)
	}
	if check.IfNil(args.CoreData.AddressPubKeyConverter()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilAddressPublicKeyConverter)
	}
	if check.IfNil(args.CoreData.EpochNotifier()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilEpochNotifier)
	}
	if check.IfNil(args.CoreData.ValidatorPubKeyConverter()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilPubKeyConverter)
	}
	if check.IfNil(args.CoreData.InternalMarshalizer()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilInternalMarshalizer)
	}
	if check.IfNil(args.CoreData.Uint64ByteSliceConverter()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilUint64ByteSliceConverter)
	}
	if check.IfNil(args.Crypto) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilCryptoComponentsHolder)
	}
	if check.IfNil(args.Crypto.BlockSignKeyGen()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilBlockSignKeyGen)
	}
	if check.IfNil(args.State) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilStateComponentsHolder)
	}
	if check.IfNil(args.State.AccountsAdapter()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilAccountsAdapter)
	}
	if check.IfNil(args.Network) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilNetworkComponentsHolder)
	}
	if check.IfNil(args.Network.NetworkMessenger()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilMessenger)
	}
	if check.IfNil(args.Network.InputAntiFloodHandler()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilInputAntiFloodHandler)
	}
	if args.SystemSCConfig == nil {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilSystemSCConfig)
	}
	if check.IfNil(args.BootstrapComponents) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilBootstrapComponentsHolder)
	}
	if check.IfNil(args.BootstrapComponents.ShardCoordinator()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilShardCoordinator)
	}
	if check.IfNil(args.BootstrapComponents.EpochBootstrapParams()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilBootstrapParamsHandler)
	}
	if check.IfNil(args.StatusComponents) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilStatusComponentsHolder)
	}
	if check.IfNil(args.StatusComponents.OutportHandler()) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilOutportHandler)
	}
	if check.IfNil(args.HistoryRepo) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilHistoryRepository)
	}
	if check.IfNil(args.StatusCoreComponents) {
		return fmt.Errorf("%s: %w", baseErrMessage, errorsMx.ErrNilStatusCoreComponents)
	}
	if check.IfNil(args.TxExecutionOrderHandler) {
		return fmt.Errorf("%s: %w", baseErrMessage, process.ErrNilTxExecutionOrderHandler)
	}

	return nil
}

// drwaNativeSaveDrainBound bounds the shutdown wait for admitted DRWA block
// work. After it, closing proceeds as before: a late capture is refused and
// revokes continuity (fail closed).
var drwaNativeSaveDrainBound = 30 * time.Second

// closeDRWANativeSaves runs before any storage owner closes: process
// components close before data components. Ordinary nodes have no gate.
func (pc *processComponents) closeDRWANativeSaves() {
	if pc.drwaNativeSaves == nil {
		return
	}
	idle := pc.drwaNativeSaves.closeNativeSaves()
	timer := time.NewTimer(drwaNativeSaveDrainBound)
	defer timer.Stop()
	select {
	case <-idle:
	case <-timer.C:
		log.Error("DRWA native saves did not finish before storage close; a late capture is refused and revokes continuity",
			"bound", drwaNativeSaveDrainBound)
	}
}

// Close closes all underlying components that need closing
func (pc *processComponents) Close() error {
	// Before any owner or storage closes: no DRWA block work may save after it.
	pc.closeDRWANativeSaves()
	if attempt := pc.drwaOriginalStartup; attempt != nil {
		err := errors.Join(pc.drwaShardRegistrationTerminal.Close(), pc.drwaPrivateRegistrationAck.Close())
		err = attempt.retire(err)
		return errors.Join(err, pc.drwaNetworkIdentity.Close())
	}
	startupAbort := pc.drwaOriginalExecution != nil
	var executionCloseErr error
	if startupAbort {
		pc.drwaOriginalExecution.Fence()
		executionCloseErr = pc.executionManager.Close()
		pc.drwaOriginalExecution.Wait()
	}
	log.LogIfError(pc.drwaShardRegistrationTerminal.Close())
	log.LogIfError(pc.drwaPrivateRegistrationAck.Close())
	if !check.IfNil(pc.blockProcessor) {
		log.LogIfError(pc.blockProcessor.Close())
	}
	if !startupAbort && !check.IfNil(pc.executionManager) {
		log.LogIfError(pc.executionManager.Close())
	}
	if !check.IfNil(pc.validatorsProvider) {
		log.LogIfError(pc.validatorsProvider.Close())
	}
	if !check.IfNil(pc.miniBlocksPoolCleaner) {
		log.LogIfError(pc.miniBlocksPoolCleaner.Close())
	}
	if !check.IfNil(pc.txsPoolCleaner) {
		log.LogIfError(pc.txsPoolCleaner.Close())
	}
	if !check.IfNil(pc.epochStartTrigger) {
		log.LogIfError(pc.epochStartTrigger.Close())
	}
	if !check.IfNil(pc.importHandler) {
		log.LogIfError(pc.importHandler.Close())
	}
	// only calling close on the mainInterceptorsContainer as it should be the same interceptors on full archive
	if !check.IfNil(pc.mainInterceptorsContainer) {
		log.LogIfError(pc.mainInterceptorsContainer.Close())
	}
	if !check.IfNil(pc.vmFactoryForTxSimulator) {
		log.LogIfError(pc.vmFactoryForTxSimulator.Close())
	}
	if !check.IfNil(pc.vmFactoryForProcessing) {
		log.LogIfError(pc.vmFactoryForProcessing.Close())
	}
	if !check.IfNil(pc.txsSender) {
		log.LogIfError(pc.txsSender.Close())
	}
	if !check.IfNil(pc.interceptedDataVerifierFactory) {
		log.LogIfError(pc.interceptedDataVerifierFactory.Close())
	}
	if !check.IfNil(pc.aotSelector) {
		log.LogIfError(pc.aotSelector.Close())
	}
	if !check.IfNil(pc.blockTracker) {
		log.LogIfError(pc.blockTracker.Close())
	}

	// Keep the original identity through the last native consumer close.
	if startupAbort {
		return errors.Join(executionCloseErr, pc.drwaNetworkIdentity.Close())
	}
	return pc.drwaNetworkIdentity.Close()
}

func wrapTxsInfo(txs map[string]*outport.TxInfo) map[string]data.TransactionHandler {
	ret := make(map[string]data.TransactionHandler, len(txs))
	for hash, tx := range txs {
		ret[hash] = tx.Transaction
	}

	return ret
}

func wrapSCRsInfo(scrs map[string]*outport.SCRInfo) map[string]data.TransactionHandler {
	ret := make(map[string]data.TransactionHandler, len(scrs))
	for hash, scr := range scrs {
		ret[hash] = scr.SmartContractResult
	}

	return ret
}

func wrapReceipts(receipts map[string]*receipt.Receipt) map[string]data.TransactionHandler {
	ret := make(map[string]data.TransactionHandler, len(receipts))
	for hash, r := range receipts {
		ret[hash] = r
	}

	return ret
}

func wrapLogs(logs []*transaction.LogData) []data.LogDataHandler {
	ret := make([]data.LogDataHandler, len(logs))

	for idx, logData := range logs {
		ret[idx] = &transaction.LogData{
			Log:    logData.Log,
			TxHash: logData.TxHash,
		}
	}

	return ret
}

func (pcf *processComponentsFactory) setInitialProgrammeGenesisData(arg *processGenesis.ArgsGenesisBlockCreator) {
	arg.DRWAInitialProgrammes = drwa.CloneInitialProgrammeEvidence(pcf.drwaInitialProgrammes)
	arg.DRWAInitialProgrammeLimits = pcf.drwaInitialProgrammeLimits.Clone()
	if pcf.drwaInitialProgrammeStartup != nil && !pcf.drwaInitialProgrammeStartup.Persisted {
		minimum := pcf.drwaInitialProgrammeStartup.Minimum
		arg.DRWAMinimumGenesis = &minimum
	}
}
