//go:build linux

package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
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

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory"
	bootstrapComp "github.com/multiversx/mx-chain-go/factory/bootstrap"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

type x20NativeGenesisReader struct {
	marshal.Marshalizer
	mu     sync.Mutex
	header []byte
}

func (r *x20NativeGenesisReader) Marshal(value interface{}) ([]byte, error) {
	raw, err := r.Marshalizer.Marshal(value)
	if header, ok := value.(data.MetaHeaderHandler); ok && err == nil && header.GetNonce() == 0 && len(header.GetValidatorStatsRootHash()) != 0 {
		r.mu.Lock()
		r.header = bytes.Clone(raw)
		r.mu.Unlock()
	}
	return raw, err
}

type x20NativeCore struct {
	factory.CoreComponentsHandler
	marshalizer marshal.Marshalizer
}

func (c *x20NativeCore) InternalMarshalizer() marshal.Marshalizer { return c.marshalizer }

func x20CloseNativeOwner(t *testing.T, owner io.Closer) {
	t.Helper()
	t.Cleanup(func() { require.NoError(t, owner.Close()) })
}

// All inputs are synthetic. Enter at the runner's existing acquisition
// handover and let the managed pipeline validate and consume the native store.
func x20ClassifiedNativeRunner(t *testing.T, genesis []byte, acceptRelease bool, start int64, roleRoot ...string) (*nodeRunner, []byte) {
	t.Helper()
	root := t.TempDir()
	if len(roleRoot) != 0 {
		require.Len(t, roleRoot, 1)
		root = roleRoot[0]
		require.NoError(t, os.MkdirAll(root, 0700))
	}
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
	cfg.ConfigurationPathsHolder.ValidatorKey = x20EphemeralValidator(t, root)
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

func x20ReadFinalizedGenesis(t *testing.T, start int64) (finalized []byte) {
	t.Helper()
	t.Run("derive independent synthetic input through native genesis finalization", func(t *testing.T) {
		runner, _ := x20ClassifiedNativeRunner(t, nil, true, start)
		require.NoError(t, runner.prepareDRWAComponentCycle())
		cfg := runner.configs
		ApplyArchCustomConfigs(cfg)
		core, err := runner.CreateManagedCoreComponents(make(chan endProcess.ArgEndProcess, 1))
		require.NoError(t, err)
		x20CloseNativeOwner(t, core)
		observer := &x20NativeGenesisReader{Marshalizer: core.InternalMarshalizer()}
		observed := &x20NativeCore{CoreComponentsHandler: core, marshalizer: observer}
		statusCore, err := runner.CreateManagedStatusCoreComponents(observed)
		require.NoError(t, err)
		x20CloseNativeOwner(t, statusCore)
		crypto, err := runner.CreateManagedCryptoComponents(observed)
		require.NoError(t, err)
		x20CloseNativeOwner(t, crypto)
		network, err := runner.CreateManagedNetworkComponents(observed, statusCore, crypto)
		require.NoError(t, err)
		x20CloseNativeOwner(t, network)
		bootstrap, err := runner.CreateManagedBootstrapComponents(statusCore, observed, crypto, network)
		require.NoError(t, err)
		x20CloseNativeOwner(t, bootstrap)
		datum, err := runner.CreateManagedDataComponents(statusCore, observed, bootstrap, crypto)
		require.NoError(t, err)
		x20CloseNativeOwner(t, datum)
		state, err := runner.CreateManagedStateComponents(observed, datum, statusCore)
		require.NoError(t, err)
		x20CloseNativeOwner(t, state)

		shuffler, err := bootstrapComp.CreateNodesShuffleOut(core.GenesisNodesSetup(), cfg.GeneralConfig.EpochStartConfig,
			core.ChanStopNodeProcess(), core.ChainParametersHandler())
		require.NoError(t, err)
		x20CloseNativeOwner(t, shuffler)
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
		x20CloseNativeOwner(t, status)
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

func x20ReserveLocalPorts(t *testing.T) [2]string {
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

func x20ListenerPort(t *testing.T, address string) int {
	t.Helper()
	_, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	value, err := strconv.Atoi(port)
	require.NoError(t, err)
	return value
}

func TestDRWAOriginalGenerationNativeCyclePreservesIdentityAndClosesIngress(t *testing.T) {
	start := time.Now().Add(-time.Minute).Unix()
	genesis := x20ReadFinalizedGenesis(t, start)
	require.NotEmpty(t, genesis)
	for _, mode := range []struct {
		name   string
		accept bool
	}{{"capture release rejected", false}, {"capture succeeds", true}} {
		t.Run(mode.name, func(t *testing.T) {
			runner, identity := x20ClassifiedNativeRunner(t, genesis, mode.accept, start)
			addresses := x20ReserveLocalPorts(t)
			runner.configs.MainP2pConfig.Node.Port = strconv.Itoa(x20ListenerPort(t, addresses[0]))
			runner.configs.FullArchiveP2pConfig.Node.Port = strconv.Itoa(x20ListenerPort(t, addresses[1]))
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
			require.True(t, runner.drwaOriginalCaptureBound)
			require.Equal(t, sha256.Sum256(raw), runner.drwaOriginalCapturePin)
			var capture batch.Batch
			require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(&capture, raw))
			require.GreaterOrEqual(t, len(capture.Data), 7)
			require.Len(t, capture.Data[3], 4)
			require.Len(t, capture.Data, 8+int(binary.BigEndian.Uint32(capture.Data[3])))
			require.Equal(t, []byte(outputName), capture.Data[0])
			require.Equal(t, identity, capture.Data[1])
			require.Equal(t, commitment, capture.Data[2])
			require.Equal(t, binary.BigEndian.Uint32(capture.Data[4]), runner.drwaOriginalCaptureRole)
			for _, field := range capture.Data[3:] {
				require.NotEmpty(t, field)
			}
		})
	}
}
