package network

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	libp2p "github.com/multiversx/mx-chain-communication-go/p2p"
	libp2pCrypto "github.com/multiversx/mx-chain-communication-go/p2p/libp2p/crypto"
	libp2pDisabled "github.com/multiversx/mx-chain-communication-go/p2p/libp2p/disabled"
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/consensus"
	p2pDebug "github.com/multiversx/mx-chain-go/debug/p2p"
	"github.com/multiversx/mx-chain-go/errors"
	"github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/factory/disabled"
	"github.com/multiversx/mx-chain-go/p2p"
	p2pConfig "github.com/multiversx/mx-chain-go/p2p/config"
	p2pDisabled "github.com/multiversx/mx-chain-go/p2p/disabled"
	p2pFactory "github.com/multiversx/mx-chain-go/p2p/factory"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/rating/peerHonesty"
	antifloodFactory "github.com/multiversx/mx-chain-go/process/throttle/antiflood/factory"
	"github.com/multiversx/mx-chain-go/storage/cache"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	logger "github.com/multiversx/mx-chain-logger-go"
)

// NetworkComponentsFactoryArgs holds the arguments to create a network component handler instance
type NetworkComponentsFactoryArgs struct {
	DRWAOriginalStartup   bool
	MainP2pConfig         p2pConfig.P2PConfig
	FullArchiveP2pConfig  p2pConfig.P2PConfig
	MainConfig            config.Config
	RatingsConfig         config.RatingsConfig
	StatusHandler         core.AppStatusHandler
	PreferredPeersSlices  []string
	BootstrapWaitTime     time.Duration
	NodeOperationMode     common.NodeOperation
	ConnectionWatcherType string
	CryptoComponents      factory.CryptoComponentsHolder
	CoreComponents        process.CoreComponentsHolder
}

type networkComponentsFactory struct {
	drwaOriginalStartup   bool
	mainP2PConfig         p2pConfig.P2PConfig
	fullArchiveP2PConfig  p2pConfig.P2PConfig
	mainConfig            config.Config
	ratingsConfig         config.RatingsConfig
	statusHandler         core.AppStatusHandler
	preferredPeersSlices  []string
	bootstrapWaitTime     time.Duration
	nodeOperationMode     common.NodeOperation
	connectionWatcherType string
	cryptoComponents      factory.CryptoComponentsHolder
	coreComponents        process.CoreComponentsHolder
}

type networkComponentsHolder struct {
	startupDebugger      p2p.Debugger
	netMessenger         p2p.Messenger
	preferredPeersHolder p2p.PreferredPeersHolderHandler
}

// networkComponents struct holds the network components
type networkComponents struct {
	mainNetworkHolder        networkComponentsHolder
	fullArchiveNetworkHolder networkComponentsHolder
	peersRatingHandler       p2p.PeersRatingHandler
	peersRatingMonitor       p2p.PeersRatingMonitor
	inputAntifloodHandler    factory.P2PAntifloodHandler
	outputAntifloodHandler   factory.P2PAntifloodHandler
	pubKeyTimeCacher         process.TimeCacher
	topicFloodPreventer      process.TopicFloodPreventer
	floodPreventers          []process.FloodPreventer
	peerBlackListHandler     process.PeerBlackListCacher
	peerHonestyHandler       consensus.PeerHonestyHandler
	closeFunc                context.CancelFunc
}

var log = logger.GetOrCreate("factory")

// NewNetworkComponentsFactory returns a new instance of a network components factory
func NewNetworkComponentsFactory(
	args NetworkComponentsFactoryArgs,
) (*networkComponentsFactory, error) {
	if check.IfNil(args.StatusHandler) {
		return nil, errors.ErrNilStatusHandler
	}
	if check.IfNil(args.CoreComponents) {
		return nil, process.ErrNilCoreComponentsHolder
	}
	if check.IfNil(args.CoreComponents.InternalMarshalizer()) {
		return nil, fmt.Errorf("%w in NewNetworkComponentsFactory", errors.ErrNilMarshalizer)
	}
	if check.IfNil(args.CoreComponents.SyncTimer()) {
		return nil, errors.ErrNilSyncTimer
	}
	if check.IfNil(args.CoreComponents.ProcessConfigsHandler()) {
		return nil, fmt.Errorf("%w in NewNetworkComponentsFactory", process.ErrNilProcessConfigsHandler)
	}
	if check.IfNil(args.CryptoComponents) {
		return nil, errors.ErrNilCryptoComponentsHolder
	}
	if args.NodeOperationMode != common.NormalOperation && args.NodeOperationMode != common.FullArchiveMode {
		return nil, errors.ErrInvalidNodeOperationMode
	}

	return &networkComponentsFactory{
		drwaOriginalStartup:   args.DRWAOriginalStartup,
		mainP2PConfig:         args.MainP2pConfig,
		fullArchiveP2PConfig:  args.FullArchiveP2pConfig,
		ratingsConfig:         args.RatingsConfig,
		mainConfig:            args.MainConfig,
		statusHandler:         args.StatusHandler,
		bootstrapWaitTime:     args.BootstrapWaitTime,
		preferredPeersSlices:  args.PreferredPeersSlices,
		nodeOperationMode:     args.NodeOperationMode,
		connectionWatcherType: args.ConnectionWatcherType,
		cryptoComponents:      args.CryptoComponents,
		coreComponents:        args.CoreComponents,
	}, nil
}

// Create creates and returns the network components
func (ncf *networkComponentsFactory) Create() (*networkComponents, error) {
	peersRatingHandler, peersRatingMonitor, err := ncf.createPeersRatingComponents()
	if err != nil {
		return nil, err
	}

	mainNetworkComp, err := ncf.createMainNetworkHolder(peersRatingHandler)
	if err != nil {
		return nil, fmt.Errorf("%w for the main network holder", err)
	}

	components := &networkComponents{
		mainNetworkHolder:  mainNetworkComp,
		peersRatingHandler: peersRatingHandler,
		peersRatingMonitor: peersRatingMonitor,
		closeFunc:          func() {},
	}
	if ncf.drwaOriginalStartup {
		defer func() {
			if err != nil {
				log.LogIfError(components.Close())
			}
		}()
	}

	components.fullArchiveNetworkHolder, err = ncf.createFullArchiveNetworkHolder(peersRatingHandler)
	if err != nil {
		return nil, fmt.Errorf("%w for the full archive network holder", err)
	}

	ctx, cancelFunc := context.WithCancel(context.Background())
	components.closeFunc = cancelFunc
	if !ncf.drwaOriginalStartup {
		defer func() {
			if err != nil {
				cancelFunc()
			}
		}()
	}

	err = ncf.createAntifloodComponents(ctx, components)
	if err != nil {
		return nil, err
	}

	err = mainNetworkComp.netMessenger.Bootstrap()
	if err != nil {
		return nil, err
	}

	mainNetworkComp.netMessenger.WaitForConnections(ncf.bootstrapWaitTime, ncf.mainP2PConfig.Node.MinNumPeersToWaitForOnBootstrap)

	err = components.fullArchiveNetworkHolder.netMessenger.Bootstrap()
	if err != nil {
		return nil, err
	}

	return components, nil
}

func (ncf *networkComponentsFactory) createAntifloodComponents(ctx context.Context, components *networkComponents) error {
	currentPid := components.mainNetworkHolder.netMessenger.ID()
	antiFloodComponents, err := antifloodFactory.NewP2PAntiFloodComponents(ctx, ncf.mainConfig, ncf.statusHandler, currentPid, ncf.coreComponents.AntifloodConfigsHandler())
	if err != nil {
		return err
	}

	inputAntifloodHandler, ok := antiFloodComponents.AntiFloodHandler.(factory.P2PAntifloodHandler)
	if !ok {
		return fmt.Errorf("%w when casting input antiflood handler to P2PAntifloodHandler", errors.ErrWrongTypeAssertion)
	}
	components.inputAntifloodHandler = inputAntifloodHandler
	components.pubKeyTimeCacher = antiFloodComponents.PubKeysCacher
	components.topicFloodPreventer = antiFloodComponents.TopicPreventer
	components.floodPreventers = antiFloodComponents.FloodPreventers
	components.peerBlackListHandler = antiFloodComponents.BlacklistHandler

	outAntifloodHandler, err := antifloodFactory.NewP2POutputAntiFlood(ctx, ncf.coreComponents.AntifloodConfigsHandler())
	if err != nil {
		return err
	}

	outputAntifloodHandler, ok := outAntifloodHandler.(factory.P2PAntifloodHandler)
	if !ok {
		return fmt.Errorf("%w when casting output antiflood handler to P2PAntifloodHandler", errors.ErrWrongTypeAssertion)
	}
	components.outputAntifloodHandler = outputAntifloodHandler

	components.peerHonestyHandler, err = ncf.createPeerHonestyHandler(
		&ncf.mainConfig,
		ncf.ratingsConfig,
		antiFloodComponents.PubKeysCacher,
	)
	return err
}

func (ncf *networkComponentsFactory) createPeerHonestyHandler(
	config *config.Config,
	ratingConfig config.RatingsConfig,
	pkTimeCache process.TimeCacher,
) (consensus.PeerHonestyHandler, error) {

	suCache, err := storageunit.NewCache(storageFactory.GetCacherFromConfig(config.PeerHonesty))
	if err != nil {
		return nil, err
	}

	return peerHonesty.NewP2pPeerHonesty(ratingConfig.PeerHonesty, pkTimeCache, suCache)
}

func (ncf *networkComponentsFactory) createNetworkHolder(
	p2pConfig p2pConfig.P2PConfig,
	logger p2p.Logger,
	peersRatingHandler p2p.PeersRatingHandler,
	networkType p2p.NetworkType,
) (networkComponentsHolder, error) {

	peersHolder, err := p2pFactory.NewPeersHolder(ncf.preferredPeersSlices)
	if err != nil {
		return networkComponentsHolder{}, err
	}

	argsMessenger := p2pFactory.ArgsNetworkMessenger{
		Marshaller:            ncf.coreComponents.InternalMarshalizer(),
		P2pConfig:             p2pConfig,
		SyncTimer:             ncf.coreComponents.SyncTimer(),
		PreferredPeersHolder:  peersHolder,
		PeersRatingHandler:    peersRatingHandler,
		ConnectionWatcherType: ncf.connectionWatcherType,
		P2pPrivateKey:         ncf.cryptoComponents.P2pPrivateKey(),
		P2pSingleSigner:       ncf.cryptoComponents.P2pSingleSigner(),
		P2pKeyGenerator:       ncf.cryptoComponents.P2pKeyGen(),
		NetworkType:           networkType,
		Logger:                logger,
	}
	// The upstream constructor checks self-seeding after opening its host
	// and does not return the host on that error. Apply the same validation
	// before entering it on the original-start path.
	if ncf.drwaOriginalStartup && len(p2pConfig.KadDhtPeerDiscovery.InitialPeerList) > 0 {
		privateKey, err := libp2pCrypto.ConvertPrivateKeyToLibp2pPrivateKey(argsMessenger.P2pPrivateKey)
		if err != nil {
			return networkComponentsHolder{}, err
		}
		id, err := peer.IDFromPrivateKey(privateKey)
		if err != nil {
			return networkComponentsHolder{}, err
		}
		for _, seeder := range p2pConfig.KadDhtPeerDiscovery.InitialPeerList {
			if strings.Contains(seeder, id.String()) {
				return networkComponentsHolder{}, fmt.Errorf("%w, self ID %s is in the initial peer list", libp2p.ErrInvalidConfig, id)
			}
		}
	}

	networkMessenger, err := p2pFactory.NewNetworkMessenger(argsMessenger)
	if err != nil {
		return networkComponentsHolder{}, err
	}

	holder := networkComponentsHolder{
		netMessenger:         networkMessenger,
		preferredPeersHolder: peersHolder,
	}
	debugger := p2pDebug.NewP2PDebugger(networkMessenger.ID())
	if ncf.drwaOriginalStartup {
		err = holder.setStartupDebugger(debugger)
		if err != nil {
			log.LogIfError(debugger.Close())
			log.LogIfError(networkMessenger.Close())
		}
	} else {
		err = networkMessenger.SetDebugger(debugger)
	}
	if err != nil {
		return networkComponentsHolder{}, err
	}

	return holder, nil
}

func (holder *networkComponentsHolder) setStartupDebugger(debugger p2p.Debugger) error {
	if err := holder.netMessenger.SetDebugger(debugger); err != nil {
		return err
	}
	holder.startupDebugger = debugger
	return nil
}

func (holder *networkComponentsHolder) detachStartupDebugger() error {
	if holder.startupDebugger == nil {
		return nil
	}
	// SetDebugger acquires the upstream write lock and joins in-progress debugger
	// calls. Delivery goroutines that the messenger has already copied can still
	// run, but thereafter use the disabled debugger and the live rating caches.
	if err := holder.netMessenger.SetDebugger(libp2pDisabled.NewP2PDebugger()); err != nil {
		return err
	}
	debugger := holder.startupDebugger
	holder.startupDebugger = nil
	return debugger.Close()
}

func (ncf *networkComponentsFactory) createMainNetworkHolder(peersRatingHandler p2p.PeersRatingHandler) (networkComponentsHolder, error) {
	loggerInstance := logger.GetOrCreate("main/p2p")
	return ncf.createNetworkHolder(ncf.mainP2PConfig, loggerInstance, peersRatingHandler, p2p.MainNetwork)
}

func (ncf *networkComponentsFactory) createFullArchiveNetworkHolder(peersRatingHandler p2p.PeersRatingHandler) (networkComponentsHolder, error) {
	if ncf.nodeOperationMode != common.FullArchiveMode {
		return networkComponentsHolder{
			netMessenger:         p2pDisabled.NewNetworkMessenger(),
			preferredPeersHolder: disabled.NewPreferredPeersHolder(),
		}, nil
	}

	loggerInstance := logger.GetOrCreate("full-archive/p2p")

	return ncf.createNetworkHolder(ncf.fullArchiveP2PConfig, loggerInstance, peersRatingHandler, p2p.FullArchiveNetwork)
}

func (ncf *networkComponentsFactory) createPeersRatingComponents() (p2p.PeersRatingHandler, p2p.PeersRatingMonitor, error) {
	peersRatingCfg := ncf.mainConfig.PeersRatingConfig
	topRatedCache, err := cache.NewLRUCache(peersRatingCfg.TopRatedCacheCapacity)
	if err != nil {
		return nil, nil, err
	}
	badRatedCache, err := cache.NewLRUCache(peersRatingCfg.BadRatedCacheCapacity)
	if err != nil {
		return nil, nil, err
	}

	peersRatingLogger := logger.GetOrCreate("peersRating")
	argsPeersRatingHandler := p2pFactory.ArgPeersRatingHandler{
		TopRatedCache: topRatedCache,
		BadRatedCache: badRatedCache,
		Logger:        peersRatingLogger,
	}
	peersRatingHandler, err := p2pFactory.NewPeersRatingHandler(argsPeersRatingHandler)
	if err != nil {
		return nil, nil, err
	}

	argsPeersRatingMonitor := p2pFactory.ArgPeersRatingMonitor{
		TopRatedCache: topRatedCache,
		BadRatedCache: badRatedCache,
	}
	peersRatingMonitor, err := p2pFactory.NewPeersRatingMonitor(argsPeersRatingMonitor)
	if err != nil {
		return nil, nil, err
	}

	return peersRatingHandler, peersRatingMonitor, nil
}

// Close closes all underlying components that need closing
func (nc *networkComponents) Close() error {
	log.LogIfError(nc.mainNetworkHolder.detachStartupDebugger())
	log.LogIfError(nc.fullArchiveNetworkHolder.detachStartupDebugger())
	nc.closeFunc()

	if !check.IfNil(nc.inputAntifloodHandler) {
		log.LogIfError(nc.inputAntifloodHandler.Close())
	}
	if !check.IfNil(nc.outputAntifloodHandler) {
		log.LogIfError(nc.outputAntifloodHandler.Close())
	}
	if !check.IfNil(nc.peerHonestyHandler) {
		log.LogIfError(nc.peerHonestyHandler.Close())
	}

	mainNetMessenger := nc.mainNetworkHolder.netMessenger
	if !check.IfNil(mainNetMessenger) {
		log.Debug("calling close on the main network messenger instance...")
		log.LogIfError(mainNetMessenger.Close())
	}

	fullArchiveNetMessenger := nc.fullArchiveNetworkHolder.netMessenger
	if !check.IfNil(fullArchiveNetMessenger) {
		log.Debug("calling close on the full archive network messenger instance...")
		log.LogIfError(fullArchiveNetMessenger.Close())
	}

	return nil
}
