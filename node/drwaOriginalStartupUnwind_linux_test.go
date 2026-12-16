//go:build linux

package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/mcl"
	"github.com/multiversx/mx-chain-go/api/middleware"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory"
	bootstrapComp "github.com/multiversx/mx-chain-go/factory/bootstrap"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

type x20UnwindNativeGenesisReader struct {
	marshal.Marshalizer
	mu     sync.Mutex
	header []byte
}

func (r *x20UnwindNativeGenesisReader) Marshal(value interface{}) ([]byte, error) {
	raw, err := r.Marshalizer.Marshal(value)
	if header, ok := value.(data.MetaHeaderHandler); ok && err == nil && header.GetNonce() == 0 && len(header.GetValidatorStatsRootHash()) != 0 {
		r.mu.Lock()
		r.header = bytes.Clone(raw)
		r.mu.Unlock()
	}
	return raw, err
}

type x20UnwindNativeCore struct {
	factory.CoreComponentsHandler
	marshalizer marshal.Marshalizer
}

func (c *x20UnwindNativeCore) InternalMarshalizer() marshal.Marshalizer { return c.marshalizer }

func x20UnwindCloseNativeOwner(t *testing.T, owner io.Closer) {
	t.Helper()
	t.Cleanup(func() { require.NoError(t, owner.Close()) })
}

// All inputs are synthetic. Enter at the runner's existing acquisition
// handover and let the managed pipeline validate and consume the native store.
func x20UnwindClassifiedNativeRunner(t *testing.T, genesis []byte, acceptRelease bool, start int64) (*nodeRunner, []byte) {
	t.Helper()
	root := t.TempDir()
	cfg, err := testscommon.CreateTestConfigs(root, originalConfigsPath)
	require.NoError(t, err)
	cfg.FlagsConfig.DbDir = root
	cfg.FlagsConfig.BootstrapRoundIndex = math.MaxUint64
	cfg.FlagsConfig.UseHealthService = true
	cfg.FlagsConfig.Version = "v2.1.9"
	cfg.GeneralConfig.GeneralSettings.StartInEpochEnabled = false
	cfg.GeneralConfig.NTPConfig.Hosts = nil
	cfg.GeneralConfig.StoragePruning.NumActivePersisters = 4
	cfg.MainP2pConfig.KadDhtPeerDiscovery.Enabled = false
	cfg.FullArchiveP2pConfig.KadDhtPeerDiscovery.Enabled = false
	cfg.PreferencesConfig.Preferences.FullArchive = true
	cfg.PreferencesConfig.Preferences.DestinationShardAsObserver = "0"
	cfg.MainP2pConfig.Node.Transports.TCP.ListenAddress = "/ip4/127.0.0.1/tcp/%d"
	cfg.MainP2pConfig.Node.Transports.TCP.PreventPortReuse = true
	cfg.FullArchiveP2pConfig.Node.Transports.TCP.ListenAddress = "/ip4/127.0.0.1/tcp/%d"
	cfg.FullArchiveP2pConfig.Node.Transports.TCP.PreventPortReuse = true
	cfg.ConfigurationPathsHolder.ValidatorKey = x20UnwindEphemeralValidator(t, root)
	cfg.NodesConfig.StartTime = start
	originalNodes, err := os.ReadFile(cfg.ConfigurationPathsHolder.Nodes)
	require.NoError(t, err)
	var setup map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(originalNodes, &setup))
	setup["startTime"] = json.RawMessage(strconv.FormatInt(start, 10))
	nodes, err := json.Marshal(setup)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cfg.ConfigurationPathsHolder.Nodes, nodes, 0600))

	chain := []byte(cfg.GeneralConfig.GeneralSettings.ChainID)
	path := filepath.Join(root, common.DefaultDBPath, string(chain))
	require.NoError(t, os.MkdirAll(path, 0700))
	store, err := readOriginalDirectory(path)
	require.NoError(t, err)
	marshaller, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	epoch := cfg.GeneralConfig.EpochStartConfig.GenesisEpoch
	if genesis == nil {
		genesis, err = marshaller.Marshal(&block.MetaBlock{ChainID: chain, Epoch: epoch,
			RootHash: hasher.Compute("deliberately different fixture genesis"), RandSeed: []byte{1}})
		require.NoError(t, err)
	}
	hash := hasher.Compute(string(genesis))
	domain, err := common.ComputeDRWANetworkDomain(chain, hash, hasher)
	require.NoError(t, err)
	rawIdentity, err := marshaller.Marshal(&batch.Batch{Data: [][]byte{[]byte("DRWA/DEPLOYMENT-IDENTITY/v1"), chain,
		binary.BigEndian.AppendUint32(nil, epoch), genesis, hash, domain}})
	require.NoError(t, err)
	identityPath := filepath.Join(root, "identity.bin")
	require.NoError(t, os.WriteFile(identityPath, rawIdentity, 0600))
	cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity = &config.DRWADeploymentIdentityConfig{
		Path: identityPath, SHA256: fmt.Sprintf("%x", sha256.Sum256(rawIdentity)), MaxBytes: 16384, MaxChainIDBytes: 64, MaxHeaderBytes: 8192,
		DB: config.DBConfig{BatchDelaySeconds: 1, MaxBatchSize: 1, MaxOpenFiles: 8},
	}

	overlay := []byte("DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n")
	cfg.ConfigurationPathsHolder.DRWA = filepath.Join(root, "drwa.toml")
	require.NoError(t, os.WriteFile(cfg.ConfigurationPathsHolder.DRWA, overlay, 0600))
	programme, datum := filepath.Join(root, "programme"), qualStageARaw(t)
	require.NoError(t, os.WriteFile(programme, datum, 0600))
	cfg.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs = []config.DRWAInitialProgrammeInput{{Path: programme, SHA256: fmt.Sprintf("%x", sha256.Sum256(datum))}}
	release := qualR22ExecutingPin(t)
	selected := &config.DRWAStartupConfiguration{RecordDigest: sha256.Sum256([]byte("fixture startup")),
		MainConfigDigest: sha256.Sum256([]byte("fixture main")), RestartConfigDigest: sha256.Sum256([]byte("fixture restart")),
		Exclusions: cfg.GeneralConfig.HardforkRoundExclusions, ReleaseBinary: release}
	startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: path, RecordDigest: selected.RecordDigest,
		SelectedConfiguration: selected, ReleaseBinary: release, Limits: *qualStageALimits(), OverlaySHA256: sha256.Sum256(overlay),
		OverlayMaxBytes: int64(len(overlay)), Minimum: config.DRWAMinimumGenesis{ProfileDigest: [32]byte{1}, ReleaseDigest: [32]byte{2}, MaxEverTokens: 8, RegistryProofBytes: 4096}}
	cfg.DRWAInitialProgrammeStartup = startup
	companion := config.DRWAInitialProgrammeCompanion{NativeHistory: config.DRWANativeHistoryLimits{Bytes: 8 << 20, Entries: 32768}}
	cfg.DRWAInitialProgrammeCompanion = companion
	return &nodeRunner{configs: cfg, drwaOriginalStartup: startup.Clone(), drwaOriginalCompanion: companion, drwaOriginal: &acquiredDRWAOriginal{path: path, store: store,
		executedRelease: func(s *config.DRWAInitialProgrammeStartup) bool { return acceptRelease && s.ReleaseBinary == release }}}, rawIdentity
}

func x20UnwindReadFinalizedGenesis(t *testing.T, start int64) (finalized []byte) {
	t.Helper()
	t.Run("derive independent synthetic input through native genesis finalization", func(t *testing.T) {
		runner, _ := x20UnwindClassifiedNativeRunner(t, nil, true, start)
		require.NoError(t, runner.prepareDRWAComponentCycle())
		cfg := runner.configs
		ApplyArchCustomConfigs(cfg)
		core, err := runner.CreateManagedCoreComponents(make(chan endProcess.ArgEndProcess, 1))
		require.NoError(t, err)
		x20UnwindCloseNativeOwner(t, core)
		observer := &x20UnwindNativeGenesisReader{Marshalizer: core.InternalMarshalizer()}
		observed := &x20UnwindNativeCore{CoreComponentsHandler: core, marshalizer: observer}
		statusCore, err := runner.CreateManagedStatusCoreComponents(observed)
		require.NoError(t, err)
		x20UnwindCloseNativeOwner(t, statusCore)
		crypto, err := runner.CreateManagedCryptoComponents(observed)
		require.NoError(t, err)
		x20UnwindCloseNativeOwner(t, crypto)
		network, err := runner.CreateManagedNetworkComponents(observed, statusCore, crypto)
		require.NoError(t, err)
		x20UnwindCloseNativeOwner(t, network)
		bootstrap, err := runner.CreateManagedBootstrapComponents(statusCore, observed, crypto, network)
		require.NoError(t, err)
		x20UnwindCloseNativeOwner(t, bootstrap)
		datum, err := runner.CreateManagedDataComponents(statusCore, observed, bootstrap, crypto)
		require.NoError(t, err)
		x20UnwindCloseNativeOwner(t, datum)
		state, err := runner.CreateManagedStateComponents(observed, datum, statusCore)
		require.NoError(t, err)
		x20UnwindCloseNativeOwner(t, state)

		shuffler, err := bootstrapComp.CreateNodesShuffleOut(core.GenesisNodesSetup(), cfg.GeneralConfig.EpochStartConfig,
			core.ChanStopNodeProcess(), core.ChainParametersHandler())
		require.NoError(t, err)
		x20UnwindCloseNativeOwner(t, shuffler)
		bootstrapStore, err := datum.StorageService().GetStorer(dataRetriever.BootstrapUnit)
		require.NoError(t, err)
		params := bootstrap.EpochBootstrapParams()
		coordinator, err := bootstrapComp.CreateNodesCoordinator(shuffler, core.GenesisNodesSetup(), cfg.PreferencesConfig.Preferences,
			core.EpochStartNotifierWithConfirm(), crypto.PublicKey(), observer, core.Hasher(), core.Rater(), bootstrapStore,
			core.NodesShuffler(), bootstrap.ShardCoordinator().SelfId(), params, params.Epoch(), core.ChanStopNodeProcess(), core.NodeTypeProvider(),
			core.EnableEpochsHandler(), datum.Datapool().CurrentEpochValidatorInfo(), bootstrap.NodesCoordinatorRegistryFactory(), core.ChainParametersHandler())
		require.NoError(t, err)
		require.NoError(t, installDRWAStartupSets(true, coordinator, bootstrap))
		status, err := runner.CreateManagedStatusComponents(statusCore, observed, network, bootstrap, state, coordinator, false, crypto)
		require.NoError(t, err)
		x20UnwindCloseNativeOwner(t, status)
		gas, err := forking.NewGasScheduleNotifier(forking.ArgsNewGasScheduleNotifier{
			GasScheduleConfig: cfg.EpochConfig.GasSchedule, ConfigDir: cfg.ConfigurationPathsHolder.GasScheduleDirectoryName,
			EpochNotifier: core.EpochNotifier(), WasmVMChangeLocker: core.WasmVMChangeLocker(),
		})
		require.NoError(t, err)
		components, err := runner.CreateManagedProcessComponents(observed, crypto, network, bootstrap, state, datum, status, statusCore, gas, coordinator)
		require.Nil(t, components)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		observer.mu.Lock()
		finalized = bytes.Clone(observer.header)
		observer.mu.Unlock()
		require.NotEmpty(t, finalized)
		require.NoDirExists(t, filepath.Join(cfg.DRWAInitialProgrammeStartup.OriginalDatabasePath, drwa.DeploymentIdentityRecord))
	})
	return finalized
}

func x20UnwindReserveLocalPorts(t *testing.T) [2]string {
	t.Helper()
	var addresses [2]string
	for index := range addresses {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		defer listener.Close()
		addresses[index] = listener.Addr().String()
	}
	return addresses
}

func x20UnwindListenerPort(t *testing.T, address string) int {
	t.Helper()
	_, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	value, err := strconv.Atoi(port)
	require.NoError(t, err)
	return value
}

func x20UnwindEphemeralValidator(t *testing.T, root string) string {
	t.Helper()
	secret, public := signing.NewKeyGenerator(mcl.NewSuiteBLS12()).GeneratePair()
	secretBytes, err := secret.ToByteArray()
	require.NoError(t, err)
	publicBytes, err := public.ToByteArray()
	require.NoError(t, err)
	name := filepath.Join(root, "validator.pem")
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	require.NoError(t, err)
	saveErr := core.SaveSkToPemFile(file, hex.EncodeToString(publicBytes), []byte(hex.EncodeToString(secretBytes)))
	require.NoError(t, file.Close())
	require.NoError(t, saveErr)
	return name
}

func TestDRWAOriginalGenerationHTTPInitFailurePrecedesProcessingAndClosesListeners(t *testing.T) {
	start := time.Now().Add(-time.Minute).Unix()
	runner, _ := x20UnwindClassifiedNativeRunner(t, x20UnwindReadFinalizedGenesis(t, start), true, start)
	runner.configs.FlagsConfig.RestApiInterface = "127.0.0.1:0"
	web := &runner.configs.GeneralConfig.WebServerAntiflood
	web.WebServerAntifloodEnabled = true
	web.SameSourceRequests = 1
	web.SimultaneousRequests = 0
	addresses := x20UnwindBindNativeTestPorts(t, runner)
	verifyCalled := false
	verify := runner.drwaOriginal.executedRelease
	runner.drwaOriginal.executedRelease = func(startup *config.DRWAInitialProgrammeStartup) bool {
		verifyCalled = true
		return verify(startup)
	}

	stop, err := runner.executeOneComponentCreationCycle(make(chan endProcess.ArgEndProcess, 1))
	assert.True(t, stop)
	assert.ErrorIs(t, err, middleware.ErrInvalidMaxNumRequests)
	assert.False(t, verifyCalled, "HTTP initialization must fail before native processing and capture")
	unit := filepath.Join(runner.configs.DRWAInitialProgrammeStartup.OriginalDatabasePath, drwa.DeploymentIdentityRecord)
	assert.NoDirExists(t, unit)
	x20UnwindRequireNativePortsReleased(t, addresses)
}

func TestDRWAOriginalGenerationIdentityErrorClosesListenersBeforeCapture(t *testing.T) {
	start := time.Now().Add(-time.Minute).Unix()
	runner, _ := x20UnwindClassifiedNativeRunner(t, nil, true, start)
	addresses := x20UnwindBindNativeTestPorts(t, runner)

	stop, err := runner.executeOneComponentCreationCycle(make(chan endProcess.ArgEndProcess, 1))
	assert.True(t, stop)
	assert.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	x20UnwindRequireNativePortsReleased(t, addresses)
}

func x20UnwindBindNativeTestPorts(t *testing.T, runner *nodeRunner) [2]string {
	t.Helper()
	addresses := x20UnwindReserveLocalPorts(t)
	runner.configs.MainP2pConfig.Node.Port = strconv.Itoa(x20UnwindListenerPort(t, addresses[0]))
	runner.configs.FullArchiveP2pConfig.Node.Port = strconv.Itoa(x20UnwindListenerPort(t, addresses[1]))
	return addresses
}

func x20UnwindRequireNativePortsReleased(t *testing.T, addresses [2]string) {
	t.Helper()
	for _, address := range addresses {
		listener, err := net.Listen("tcp4", address)
		if assert.NoError(t, err, "native listener must close before the factory error returns") {
			assert.NoError(t, listener.Close())
		}
	}
}

func TestDRWAOriginalGenerationWiringNativeCyclePreservesIdentityAndClosesIngress(t *testing.T) {
	start := time.Now().Add(-time.Minute).Unix()
	genesis := x20UnwindReadFinalizedGenesis(t, start)
	require.NotEmpty(t, genesis)
	for _, mode := range []struct {
		name   string
		accept bool
	}{{"capture release rejected", false}, {"capture succeeds", true}} {
		t.Run(mode.name, func(t *testing.T) {
			runner, identity := x20UnwindClassifiedNativeRunner(t, genesis, mode.accept, start)
			addresses := x20UnwindReserveLocalPorts(t)
			runner.configs.MainP2pConfig.Node.Port = strconv.Itoa(x20UnwindListenerPort(t, addresses[0]))
			runner.configs.FullArchiveP2pConfig.Node.Port = strconv.Itoa(x20UnwindListenerPort(t, addresses[1]))
			captureEntered := false
			verifyRelease := runner.drwaOriginal.executedRelease
			runner.drwaOriginal.executedRelease = func(startup *config.DRWAInitialProgrammeStartup) bool {
				if !captureEntered {
					for _, address := range addresses {
						listener, err := net.Listen("tcp4", address)
						if listener != nil {
							_ = listener.Close()
						}
						require.ErrorIs(t, err, syscall.EADDRINUSE, "native ingress is listening when capture starts")
					}
				}
				captureEntered = true
				return verifyRelease(startup)
			}
			stops := make(chan endProcess.ArgEndProcess, 1)
			stops <- endProcess.ArgEndProcess{Reason: "test requested shutdown after successful capture"}
			stop, err := runner.executeOneComponentCreationCycle(stops)
			require.True(t, captureEntered)
			if mode.accept {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, processComp.ErrDRWAOriginalGenerationCapture)
				require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
			}
			require.True(t, stop)
			for _, address := range addresses {
				listener, listenErr := net.Listen("tcp4", address)
				require.NoError(t, listenErr, "both native ingress owners released their listening sockets")
				require.NoError(t, listener.Close())
			}
			const commitmentKey = "DRWA_STARTUP_CONFIG_COMMITMENT_V1"
			const outputName = "DRWA_ORIGINAL_GENERATION_PROVENANCE_V1"
			unit := filepath.Join(runner.configs.DRWAInitialProgrammeStartup.OriginalDatabasePath, drwa.DeploymentIdentityRecord)
			db, err := leveldb.OpenFile(unit, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
			require.NoError(t, err, "identity owner released the durable store lock")
			t.Cleanup(func() { require.NoError(t, db.Close()) })
			persisted, err := db.Get([]byte(drwa.DeploymentIdentityRecord), nil)
			require.NoError(t, err)
			require.Equal(t, identity, persisted)
			commitment, err := db.Get([]byte(commitmentKey), nil)
			require.NoError(t, err)
			require.NotEmpty(t, commitment)
			output := filepath.Join(unit, outputName)
			if !mode.accept {
				_, statErr := os.Lstat(output)
				require.ErrorIs(t, statErr, os.ErrNotExist)
				return
			}
			raw, err := os.ReadFile(output)
			require.NoError(t, err)
			var capture batch.Batch
			require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(&capture, raw))
			require.GreaterOrEqual(t, len(capture.Data), 7)
			require.Len(t, capture.Data[3], 4)
			require.Len(t, capture.Data, 8+int(binary.BigEndian.Uint32(capture.Data[3])))
			require.Equal(t, []byte(outputName), capture.Data[0])
			require.Equal(t, identity, capture.Data[1])
			require.Equal(t, commitment, capture.Data[2])
			for _, field := range capture.Data[3:] {
				require.NotEmpty(t, field)
			}
		})
	}
}

func TestDRWAOriginalGenerationWiringOrdinaryCycleStartsAndStops(t *testing.T) {
	root := t.TempDir()
	cfg, err := testscommon.CreateTestConfigs(root, originalConfigsPath)
	require.NoError(t, err)
	cfg.FlagsConfig.UseHealthService = true
	cfg.GeneralConfig.GeneralSettings.StartInEpochEnabled = false
	cfg.GeneralConfig.NTPConfig.Hosts = nil
	cfg.MainP2pConfig.KadDhtPeerDiscovery.Enabled = false
	cfg.FullArchiveP2pConfig.KadDhtPeerDiscovery.Enabled = false
	cfg.ConfigurationPathsHolder.ValidatorKey = x20UnwindEphemeralValidator(t, root)
	runner, err := NewNodeRunner(cfg)
	require.NoError(t, err)
	stops := make(chan endProcess.ArgEndProcess, 1)
	// The buffered native stop is consumed after the real startup completes.
	stops <- endProcess.ArgEndProcess{Reason: "ordinary test requested shutdown"}
	stop, err := runner.executeOneComponentCreationCycle(stops)
	require.NoError(t, err)
	require.True(t, stop)
	require.False(t, runner.drwaOriginalCycleStarted.Load())
	require.Nil(t, runner.drwaContinuation)
	chain := filepath.Join(cfg.FlagsConfig.DbDir, common.DefaultDBPath, cfg.GeneralConfig.GeneralSettings.ChainID)
	entries, err := os.ReadDir(chain)
	require.NoError(t, err)
	require.NotEmpty(t, entries, "ordinary native state was persisted")
	require.NoDirExists(t, filepath.Join(chain, drwa.DeploymentIdentityRecord))
}

func TestDRWAOriginalGenerationLateStartupFailureClosesNativeOwners(t *testing.T) {
	start := time.Now().Add(-time.Minute).Unix()
	genesis := x20UnwindReadFinalizedGenesis(t, start)
	for _, failure := range []struct {
		name, errorText string
		configure       func(*config.Configs)
	}{
		{"heartbeat after sender creation", "DelayBetweenRequests", func(cfg *config.Configs) {
			cfg.GeneralConfig.HeartbeatV2.DelayBetweenPeerAuthenticationRequestsInSec = 0
		}},
		{"facade after resolver creation", "no configuration found for API routes", func(cfg *config.Configs) {
			cfg.ApiRoutesConfig.APIPackages = nil
		}},
	} {
		t.Run(failure.name, func(t *testing.T) {
			runner, identity := x20UnwindClassifiedNativeRunner(t, genesis, true, start)
			addresses := x20UnwindBindNativeTestPorts(t, runner)
			httpSocket, err := net.Listen("tcp4", "127.0.0.1:0")
			require.NoError(t, err)
			httpAddress := httpSocket.Addr().String()
			require.NoError(t, httpSocket.Close())
			runner.configs.FlagsConfig.RestApiInterface = httpAddress
			failure.configure(runner.configs)

			stop, err := runner.executeOneComponentCreationCycle(make(chan endProcess.ArgEndProcess, 1))
			require.True(t, stop)
			require.ErrorContains(t, err, failure.errorText)

			unit := filepath.Join(runner.configs.DRWAInitialProgrammeStartup.OriginalDatabasePath, drwa.DeploymentIdentityRecord)
			const outputName = "DRWA_ORIGINAL_GENERATION_PROVENANCE_V1"
			raw, err := os.ReadFile(filepath.Join(unit, outputName))
			require.NoError(t, err, "failure occurred after publishing the original capture")
			var capture batch.Batch
			require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(&capture, raw))
			require.GreaterOrEqual(t, len(capture.Data), 3)
			require.Equal(t, []byte(outputName), capture.Data[0])
			require.Equal(t, identity, capture.Data[1])

			x20UnwindRequireNativePortsReleased(t, addresses)
			httpSocket, err = net.Listen("tcp4", httpAddress)
			if assert.NoError(t, err, "startup failure must release the HTTP listener") {
				require.NoError(t, httpSocket.Close())
			}
			db, err := leveldb.OpenFile(unit, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
			require.NoError(t, err, "startup failure must release the retained identity lock")
			defer func() { require.NoError(t, db.Close()) }()
			retained, err := db.Get([]byte(drwa.DeploymentIdentityRecord), nil)
			require.NoError(t, err)
			require.Equal(t, identity, retained)
			commitment, err := db.Get([]byte("DRWA_STARTUP_CONFIG_COMMITMENT_V1"), nil)
			require.NoError(t, err)
			require.Equal(t, capture.Data[2], commitment)
		})
	}
}
