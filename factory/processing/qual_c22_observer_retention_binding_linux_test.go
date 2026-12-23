//go:build linux

package processing

// C22: the shard observer factory composition (drwaFinalityImport.go,
// observer<shard> branch) on a real read-only original release view inside
// a private user+mount namespace. Without the operator's manifest.json (an
// ordinary or readiness package) the observer binds no registration
// application, retention hold or writer reader, as a validator. With the
// record published the existing binding is unchanged.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/disabled"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/blockInfoProviders"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	c22ChildEnv   = "DRWA_C22_FACTORY_CHILD"
	c22Release    = "/opt/original-generation-release"
	c22Stage      = "/opt/c22-release-stage"
	c22ResultLine = "C22_FACTORY_RESULT "
	c22Skip       = "C22_FACTORY_UNAVAILABLE "
)

type c22FactoryObserver struct {
	Name           string
	Err            string
	Application    bool
	SourceShard    bool
	WriterReader   bool
	PruningBound   bool
	JournalChanged bool
}

// c22FactoryShardObserver composes the classified shard-1 observer as the
// "shard/original-observer" case of TestQualF3SP222RegistrationAckSelectionFactoryBinding.
func c22FactoryShardObserver(t *testing.T, name string) c22FactoryObserver {
	t.Helper()
	return c22FactoryShardObserverWith(t, name, nil)
}

// c22FactoryShardObserverWith is c22FactoryShardObserver with one edit of
// the composed factory before the finality import is built.
func c22FactoryShardObserverWith(t *testing.T, name string, edit func(*processComponentsFactory)) c22FactoryObserver {
	t.Helper()
	const shard uint32 = 1
	pcf, _ := qualSP222Factory(t)
	effective := qualS1EffectiveConfigs(t)
	pcf.config.GeneralSettings = effective.GeneralConfig.GeneralSettings
	coordinator, err := sharding.NewMultiShardCoordinator(3, shard)
	require.NoError(t, err)
	pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: coordinator}
	pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	pcf.coreData.(*factoryMock.CoreComponentsMock).FieldsSizeCheckerField = qualF2R1SizeChecker(t, pcf)
	pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
	raw := []byte("DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n")
	path := filepath.Join(t.TempDir(), "drwa.toml")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	pcf.drwaConfigurationCandidate, err = factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(effective, path, sha256.Sum256(raw), int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
	require.NoError(t, err)
	pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	pcf.drwaDeploymentIdentity = &config.DRWADeploymentIdentityConfig{DB: qualEvidenceDBConfig()}
	database := filepath.Join(t.TempDir(), "observer1", "db", "local-testnet")
	require.NoError(t, os.MkdirAll(database, 0700))
	pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: database, Minimum: config.DRWAMinimumGenesis{MaxEverTokens: 8}, Limits: config.DRWAInitialProgrammeLimits{
		RecordBytes: 4096, AggregateBytes: 1 << 16, Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10,
	}}
	service := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
	dataOwner := pcf.data.(*factoryMock.DataComponentsMock)
	dataOwner.Storage = service
	var chain data.ChainHandler
	chain, err = blockchain.NewBlockChain(disabled.NewAppStatusHandler())
	require.NoError(t, err)
	dataOwner.Blkc = chain
	accounts := qualSP225GenesisStore(t)
	before, err := accounts.RootHash()
	require.NoError(t, err)
	provider, err := blockInfoProviders.NewFinalBlockInfo(chain)
	require.NoError(t, err)
	wrapper, err := state.NewAccountsDBApi(accounts, provider)
	require.NoError(t, err)
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{FinalStateAccountsWrapper: wrapper, CurrentStateAccountsWrapper: wrapper, HistoricalStateAccountsWrapper: wrapper})
	require.NoError(t, err)
	pcf.state = &factoryMock.StateComponentsHolderStub{AccountsAdapterCalled: func() state.AccountsAdapter { return accounts }, AccountsRepositoryCalled: func() state.AccountsRepository { return repo }}
	builtIns := vmBuiltins.NewBuiltInFunctionContainer()
	_, err = pcf.installDRWAShardRegistry(accounts, builtIns)
	require.NoError(t, err)

	if edit != nil {
		edit(pcf)
	}
	got := c22FactoryObserver{Name: name}
	owner, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{})
	if err != nil {
		got.Err = err.Error()
		return got
	}
	terminal, err := pcf.drwaShardAckSelection.StartNativeApplicationTerminalObserver()
	require.NoError(t, err)
	got.Application = terminal != nil
	if terminal != nil {
		require.NoError(t, terminal.Close())
	}
	source := owner.(*drwa.FinalityImport).EvidenceRetention().(*drwaFinalityEvidence)
	got.SourceShard = source.registrationApplicationShard != nil
	got.WriterReader = source.history != nil && source.history.registrationWriterPublished != nil
	// A second attachment is refused only when the factory attached one.
	got.PruningBound = accounts.BindRegistrationAckRetainedNodes(func() (common.ModifiedHashes, error) { return nil, nil }) != nil
	after, err := accounts.RootHash()
	require.NoError(t, err)
	got.JournalChanged = !bytes.Equal(before, after) || accounts.JournalLen() != 0
	return got
}

func c22FactoryChild(t *testing.T) []c22FactoryObserver {
	unavailable := func(step string, err error) []c22FactoryObserver {
		fmt.Println(c22Skip + step + ": " + err.Error())
		return nil
	}
	if os.Geteuid() != 0 {
		return unavailable("uid map", fmt.Errorf("euid %d", os.Geteuid()))
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return unavailable("private propagation", err)
	}
	if err := unix.Mount("drwa-c22", "/opt", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0755,size=4m"); err != nil {
		return unavailable("tmpfs /opt", err)
	}
	require.NoError(t, os.MkdirAll(c22Stage, 0o755))
	require.NoError(t, os.MkdirAll(c22Release, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(c22Stage, "operator.json"), []byte("{\"mode\":\"original\"}\n"), 0o644))
	require.NoError(t, unix.Mount(c22Stage, c22Release, "", unix.MS_BIND, ""))
	require.NoError(t, unix.Mount("", c22Release, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, ""))
	var out []c22FactoryObserver
	// Ordinary or readiness package: the operator publishes no manifest.json.
	_, err := os.Lstat(filepath.Join(c22Release, "manifest.json"))
	require.True(t, os.IsNotExist(err))
	out = append(out, c22FactoryShardObserver(t, "ordinary"))
	// A lifecycle package publishes it before the node starts; its content
	// is judged by the authorization at each use, not by the binding.
	require.NoError(t, os.WriteFile(filepath.Join(c22Stage, "manifest.json"), []byte("{\"path\":\"/opt/none\",\"sha256\":\"00\"}\n"), 0o644))
	out = append(out, c22FactoryShardObserver(t, "published"))
	// C22 round 3 (C21 audit L-B, N14): only the unpublished sentinel means
	// "bind nothing". A published lifecycle package whose binding fails for
	// another reason (no proof trie depth configured: the retention
	// precondition refuses) fails the factory.
	out = append(out, c22FactoryShardObserverWith(t, "published-unbindable", func(pcf *processComponentsFactory) {
		pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory = 0
	}))
	return out
}

func TestC22ObserverFactoryBindsNoRetentionWithoutAdmission(t *testing.T) {
	if os.Getenv(c22ChildEnv) == t.Name() {
		got := c22FactoryChild(t)
		if got != nil {
			raw, err := json.Marshal(got)
			require.NoError(t, err)
			fmt.Println(c22ResultLine + string(raw))
		}
		return
	}
	exe, err := os.Executable()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.timeout=9m")
	cmd.Env = append(os.Environ(), c22ChildEnv+"="+t.Name())
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	unavailable := func(reason string) {
		if os.Getenv("DRWA_REGACK_NS_REQUIRED") != "" {
			t.Fatalf("DRWA_REGACK_NS_REQUIRED is set but the private user+mount namespace is unavailable: %s", reason)
		}
		t.Skipf("private user+mount namespace unavailable (%s)", reason)
	}
	if err = cmd.Start(); err != nil {
		unavailable("clone: " + err.Error())
		return
	}
	waitErr := cmd.Wait()
	var got []c22FactoryObserver
	for _, line := range strings.Split(stdout.String(), "\n") {
		if reason, ok := strings.CutPrefix(line, c22Skip); ok {
			unavailable(reason)
			return
		}
		if raw, ok := strings.CutPrefix(line, c22ResultLine); ok {
			require.Nil(t, got, "more than one child result")
			require.NoError(t, json.Unmarshal([]byte(raw), &got))
		}
	}
	require.NoError(t, waitErr, "child stdout:\n%s\nchild stderr:\n%s", stdout.String(), stderr.String())
	require.Equal(t, []c22FactoryObserver{
		{Name: "ordinary"},
		{Name: "published", Application: true, SourceShard: true, PruningBound: true},
		{Name: "published-unbindable", Err: drwa.ErrRegistrationAckUnavailable.Error()},
	}, got, "child stdout:\n%s\nchild stderr:\n%s", stdout.String(), stderr.String())
}
