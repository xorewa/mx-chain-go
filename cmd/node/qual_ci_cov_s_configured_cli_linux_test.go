package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
	"golang.org/x/sys/unix"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// Contract section 6 (Claude A's list from the CI-form coverage of
// ca41e66ef5): startNodeRunner L164-175 and L185-190 - the CONFIGURED CLI (a
// DRWA startup record) after NewNodeRunner succeeded: the file logger is
// attached only then, its life span applied, and it is closed when Start
// returns. Reachable only when NewNodeRunner acquires original provenance,
// which needs the host's mounts: this test builds them in a private mount
// namespace of one locked thread, as node/qual_drwa_original_acquire_linux_test.go
// does for the acquisition alone, and runs the real CLI action on that thread.
// The native file logger redirects the process's stderr, so each mode runs in
// a bounded child process (as the ordinary logger tests do).
//
// Modes:
//   - "invalid life span": the main config's LogFileLifeSpanInSec is 0; the
//     configured CLI attaches the logger after NewNodeRunner, the life span is
//     refused by the logger's own check (L171), the logger is closed (L172-174)
//     and that error is returned - no Start;
//   - "start refuses": a valid life span; Start runs and returns an error
//     (the fixture's node has no keys or genesis outputs), and the logger is
//     closed (L185-190) - the error returned is Start's.
// The namespace needs the capability the test job's own namespace gives
// (unshare --user --map-root-user); without it the test is skipped with that
// reason.

const qualCICovConfiguredChild = "QUAL_CICOV_CONFIGURED_CLI_CHILD"

// The node package's fixed release directory (node/drwaOriginalStartup_linux.go
// originalReleaseDirectory); a mismatch would refuse the acquisition.
const qualCICovReleaseDirectory = "/opt/original-generation-release"

func TestQualCICovConfiguredCLIAfterTheRunnerIsBuilt(t *testing.T) {
	if mode := os.Getenv(qualCICovConfiguredChild); mode != "" {
		qualCICovConfiguredChildRun(t, mode)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("needs the test job's user namespace (unshare --user --map-root-user): mounts cannot be built")
	}
	for _, mode := range []string{"invalid life span", "start refuses", "logger refuses", "active storage refuses", "ordinary invalid life span"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			args := []string{"-test.run=^TestQualCICovConfiguredCLIAfterTheRunnerIsBuilt$", "-test.v"}
			// A coverage run: the child writes its counters into the parent's
			// own coverage directory, which the parent's profile is built
			// from, so the configured CLI's real execution is counted.
			if dir := flag.Lookup("test.gocoverdir"); dir != nil && dir.Value.String() != "" {
				args = append(args, "-test.gocoverdir="+dir.Value.String())
			}
			cmd := exec.CommandContext(ctx, os.Args[0], args...)
			cmd.Env = append(os.Environ(), qualCICovConfiguredChild+"="+mode)
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", out)
			require.Contains(t, string(out), "--- PASS: TestQualCICovConfiguredCLIAfterTheRunnerIsBuilt", "%s", out)
			require.Contains(t, string(out), "CI-COV configured CLI ["+mode+"]", "%s", out)
		})
	}
}

func qualCICovConfiguredChildRun(t *testing.T, mode string) {
	if mode == "ordinary invalid life span" {
		qualCICovOrdinaryChildRun(t)
		return
	}
	base := t.TempDir()
	conf := filepath.Join(base, "conf")
	require.NoError(t, os.MkdirAll(conf, 0700))
	for name, fixture := range qualDRWANativeStartupFixtures {
		require.NoError(t, os.WriteFile(filepath.Join(conf, name), []byte(fixture.body), 0600))
	}
	write := func(path string, data []byte) drwaStartupMember {
		require.NoError(t, os.WriteFile(path, data, 0600))
		return drwaStartupMember{Path: path, SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Bytes: int64(len(data))}
	}
	member := func(path string) drwaStartupMember {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		return drwaStartupMember{Path: path, SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Bytes: int64(len(data))}
	}

	// The sealed inputs: a programme input, the deployment identity, the
	// profile and release declarations, and the nodes setup with a start time.
	programme := write(filepath.Join(base, "programme.toml"), []byte("# synthetic programme input\n"))
	identity := config.DRWADeploymentIdentityConfig{Path: filepath.Join(base, "identity"), SHA256: strings.Repeat("ab", 32)}
	mainPath := filepath.Join(conf, "config.toml")
	mainBody, err := os.ReadFile(mainPath)
	require.NoError(t, err)
	text := string(mainBody)
	require.Equal(t, 1, strings.Count(text, "    NumActivePersisters = 3"))
	text = strings.Replace(text, "    NumActivePersisters = 3", "    NumActivePersisters = 4", 1)
	if mode == "invalid life span" {
		require.Equal(t, 1, strings.Count(text, "LogFileLifeSpanInSec = 86400"))
		text = strings.Replace(text, "LogFileLifeSpanInSec = 86400", "LogFileLifeSpanInSec = 0", 1)
	}
	text += fmt.Sprintf("\n[[GeneralSettings.DRWAInitialProgrammeInputs]]\nPath = %q\nSHA256 = %q\n", programme.Path, programme.SHA256)
	text += fmt.Sprintf("\n[GeneralSettings.DRWADeploymentIdentity]\nPath = %q\nSHA256 = %q\n", identity.Path, identity.SHA256)
	mainMember := write(mainPath, []byte(text))
	nodesPath := filepath.Join(conf, "nodesSetup.json")
	nodesBody, err := os.ReadFile(nodesPath)
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(string(nodesBody), `"startTime": 0,`))
	nodes := write(nodesPath, bytes.Replace(nodesBody, []byte(`"startTime": 0,`), []byte(`"startTime": 1,`), 1))
	overlay := member(filepath.Join(conf, "drwa.toml"))
	profile := write(filepath.Join(base, "profile.json"), []byte(`{"max_ever_regulated_tokens":64,"registry_proof_bytes":1048576}`))
	release := write(filepath.Join(base, "release.json"), []byte(`{"profile_sha256":"`+profile.SHA256+`"}`))
	loaded, err := common.LoadMainConfig(mainPath)
	require.NoError(t, err)
	chain, epoch := loaded.GeneralSettings.ChainID, loaded.EpochStartConfig.GenesisEpoch
	require.NotEmpty(t, chain)
	require.Equal(t, []config.DRWAInitialProgrammeInput{{Path: programme.Path, SHA256: programme.SHA256}}, loaded.GeneralSettings.DRWAInitialProgrammeInputs)

	role := filepath.Join(base, "validator0")
	store := filepath.Join(role, "db", chain)
	// "start refuses": the logs directory IS the acquired store. The file
	// logger, attached only after NewNodeRunner acquired the store empty,
	// writes its file there; Start's first creation cycle consumes the
	// acquisition and rechecks that the store is the empty store acquired
	// (node/nodeRunner.go L370-373, recheckOriginalStore) and refuses with
	// drwa.ErrDeploymentIdentity before any component is built.
	logs := filepath.Join(base, "logs")
	if mode == "start refuses" {
		logs = store
	}
	// "logger refuses": a log level the logger rejects. A configured CLI
	// applies it only in the file logger it attaches after NewNodeRunner
	// (cmd/node/main.go L167-170; attachFileLogger L357-360).
	record := drwaStartupRecordInput{Mode: "original", ChainID: chain, GenesisEpoch: &epoch,
		Roles:      []drwaStartupRole{{WorkingDirectory: role, OriginalDatabasePath: store, MainConfig: mainMember}},
		Programmes: loaded.GeneralSettings.DRWAInitialProgrammeInputs, OriginalReleaseWaitMilliseconds: 2000, OriginalReleaseMaxBytes: 4096,
		Nodes: nodes, Overlay: overlay, Profile: profile, Release: release, MinimumMaxEverTokens: 64, MinimumRegistryProofBytes: 1048576,
		Limits: config.DRWAInitialProgrammeLimits{Files: 5, FileBytes: 64, AggregateBytes: 320, RecordBytes: 64, FieldBytes: 16, RoleBytes: 8,
			Members: 5, Records: 5, RetainedBytes: 320, NewRecordsPerEpoch: 5, AdmissionRole: []byte("admit"), IndependentRole: []byte("review")},
		Identity: identity}
	raw, err := toml.Marshal(record)
	require.NoError(t, err)
	recordMember := write(filepath.Join(base, "startup.toml"), raw)
	anchor := recordMember.SHA256 + ":" + strconv.FormatInt(recordMember.Bytes, 10) + ":" + recordMember.Path

	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		// Never unlocked: the thread and its mount namespace end with this goroutine.
		runtime.LockOSThread()
		require.NoError(t, unix.Unshare(unix.CLONE_NEWNS))
		require.NoError(t, unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
		tmpfs := func(path string) {
			require.NoError(t, os.MkdirAll(path, 0o700))
			require.NoError(t, unix.Mount("tmpfs", path, "tmpfs", 0, "mode=0700"))
		}
		readOnly := func(path string) {
			require.NoError(t, unix.Mount("", path, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, ""))
		}
		tmpfs(role)
		tmpfs(store)
		tmpfs("/opt")
		tmpfs(qualCICovReleaseDirectory)

		ids := func(path string) (device, inode, mount uint64) {
			var st unix.Stat_t
			require.NoError(t, unix.Stat(path, &st))
			var sx unix.Statx_t
			require.NoError(t, unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_MNT_ID, &sx))
			return uint64(st.Dev), uint64(st.Ino), sx.Mnt_id
		}
		device, inode, storeMount := ids(store)
		_, _, releaseMount := ids(qualCICovReleaseDirectory)
		stat, err := os.ReadFile("/proc/self/stat")
		require.NoError(t, err)
		fields := bytes.Fields(stat[bytes.LastIndexByte(stat, ')')+1:])
		link := func(name string) string {
			target, linkErr := os.Readlink("/proc/self/ns/" + name)
			require.NoError(t, linkErr)
			return target
		}
		ticks, err := strconv.ParseUint(string(fields[19]), 10, 64)
		require.NoError(t, err)
		// The grant as the host publishes it: the node's own field order
		// (json.MarshalIndent of its grant type, two spaces, a final LF).
		grant := struct {
			BackingPath  string `json:"backing_path"`
			BackingMount uint64 `json:"backing_mount_id"`
			ChainID      string `json:"chain_id"`
			Identity     string `json:"deployment_identity_sha256"`
			Device       uint64 `json:"device"`
			Inode        uint64 `json:"inode"`
			ReleaseMount uint64 `json:"release_mount_id"`
			Role         string `json:"role"`
			Subject      struct {
				GID        int    `json:"gid"`
				MountNS    string `json:"mountns"`
				NetNS      string `json:"netns"`
				PID        int    `json:"pid"`
				PIDNS      string `json:"pidns"`
				StartTicks uint64 `json:"start_ticks"`
				UID        int    `json:"uid"`
				UserNS     string `json:"userns"`
			} `json:"subject"`
			StartupRecord string `json:"startup_record_sha256"`
		}{BackingPath: store, BackingMount: storeMount, ChainID: chain, Identity: identity.SHA256, Device: device, Inode: inode,
			ReleaseMount: releaseMount, Role: "validator0", StartupRecord: recordMember.SHA256}
		grant.Subject.GID, grant.Subject.MountNS, grant.Subject.NetNS = os.Getegid(), link("mnt"), link("net")
		grant.Subject.PID, grant.Subject.PIDNS, grant.Subject.StartTicks = os.Getpid(), link("pid"), ticks
		grant.Subject.UID, grant.Subject.UserNS = os.Geteuid(), link("user")
		published, err := json.MarshalIndent(grant, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(qualCICovReleaseDirectory, "validator0.json"), append(published, '\n'), 0o600))
		readOnly(qualCICovReleaseDirectory)
		readOnly(role)

		app := cli.NewApp()
		app.Flags = getFlags()
		app.Action = func(ctx *cli.Context) error {
			return startNodeRunner(ctx, logger.GetOrCreate("qual-ci-cov-configured"), "base", "version")
		}
		args := []string{"qual-ci-cov", "--" + drwaStartupRecord.Name, anchor, "--" + drwaConfigurationFile.Name, overlay.Path,
			"--" + workingDirectory.Name, role, "--" + logsDirectory.Name, logs, "--" + logSaveFile.Name}
		for _, input := range [][2]string{
			{configurationFile.Name, "config.toml"}, {configurationApiFile.Name, "api.toml"},
			{configurationEconomicsFile.Name, "economics.toml"}, {configurationSystemSCFile.Name, "systemSmartContractsConfig.toml"},
			{configurationRatingsFile.Name, "ratings.toml"}, {configurationPreferencesFile.Name, "prefs.toml"},
			{externalConfigFile.Name, "external.toml"}, {p2pConfigurationFile.Name, "p2p.toml"},
			{fullArchiveP2PConfigurationFile.Name, "fullArchiveP2P.toml"}, {epochConfigurationFile.Name, "enableEpochs.toml"},
			{roundConfigurationFile.Name, "enableRounds.toml"}, {nodesFile.Name, "nodesSetup.json"},
		} {
			args = append(args, "--"+input[0], filepath.Join(conf, input[1]))
		}
		if mode == "logger refuses" {
			args = append(args, "--"+logLevel.Name, "*:NOT-A-LEVEL")
		}
		if mode == "active storage refuses" {
			args = append(args, "--"+numActivePersisters.Name, "3")
		}
		runErr = app.Run(args)
	}()
	<-done
	require.Error(t, runErr, mode)
	t.Logf("CI-COV configured CLI [%s]: %v", mode, runErr)
	if mode == "active storage refuses" {
		require.ErrorIs(t, runErr, node.ErrDRWAActiveStorageEpochs)
		require.NoDirExists(t, logs, "configured CLI must refuse before attaching the logger")
	} else if mode == "invalid life span" {
		require.Contains(t, runErr.Error(), "for the life span duration, minimum: 1s, provided: 0s")
		require.DirExists(t, logs, "the file logger was attached")
	} else if mode == "logger refuses" {
		require.NotErrorIs(t, runErr, drwa.ErrDeploymentIdentity, "not Start's refusal: the logger failed first")
		require.NotErrorIs(t, runErr, errDRWAOriginalProvenance, "past the provenance acquisition in NewNodeRunner")
		require.Contains(t, runErr.Error(), "NOT-A-LEVEL", "the logger's own refusal of the level")
	} else {
		require.ErrorIs(t, runErr, drwa.ErrDeploymentIdentity, "Start refused the store the logger wrote to")
		require.NotErrorIs(t, runErr, errDRWAOriginalProvenance, "past the provenance acquisition in NewNodeRunner")
	}
}

// qualCICovOrdinaryChildRun is the ORDINARY CLI (no startup record, no
// deployment identity, no DRWA overlay) with a zero log life span: the file
// logger is attached before the runner, as upstream does, and the life span
// refuses at cmd/node/main.go L130-132 before any flag is applied.
func qualCICovOrdinaryChildRun(t *testing.T) {
	base := t.TempDir()
	conf := filepath.Join(base, "conf")
	require.NoError(t, os.MkdirAll(conf, 0700))
	for name, fixture := range qualDRWANativeStartupFixtures {
		require.NoError(t, os.WriteFile(filepath.Join(conf, name), []byte(fixture.body), 0600))
	}
	mainPath := filepath.Join(conf, "config.toml")
	mainBody, err := os.ReadFile(mainPath)
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(string(mainBody), "LogFileLifeSpanInSec = 86400"))
	require.NoError(t, os.WriteFile(mainPath, []byte(strings.Replace(string(mainBody), "LogFileLifeSpanInSec = 86400", "LogFileLifeSpanInSec = 0", 1)), 0600))
	logs := filepath.Join(base, "logs")
	app := cli.NewApp()
	app.Flags = getFlags()
	app.Action = func(ctx *cli.Context) error {
		return startNodeRunner(ctx, logger.GetOrCreate("qual-ci-cov-ordinary"), "base", "version")
	}
	args := []string{"qual-ci-cov", "--" + workingDirectory.Name, filepath.Join(base, "work"), "--" + logsDirectory.Name, logs, "--" + logSaveFile.Name}
	for _, input := range [][2]string{
		{configurationFile.Name, "config.toml"}, {configurationApiFile.Name, "api.toml"},
		{configurationEconomicsFile.Name, "economics.toml"}, {configurationSystemSCFile.Name, "systemSmartContractsConfig.toml"},
		{configurationRatingsFile.Name, "ratings.toml"}, {configurationPreferencesFile.Name, "prefs.toml"},
		{externalConfigFile.Name, "external.toml"}, {p2pConfigurationFile.Name, "p2p.toml"},
		{fullArchiveP2PConfigurationFile.Name, "fullArchiveP2P.toml"}, {epochConfigurationFile.Name, "enableEpochs.toml"},
		{roundConfigurationFile.Name, "enableRounds.toml"}, {nodesFile.Name, "nodesSetup.json"},
	} {
		args = append(args, "--"+input[0], filepath.Join(conf, input[1]))
	}
	runErr := app.Run(args)
	require.Error(t, runErr)
	t.Logf("CI-COV configured CLI [ordinary invalid life span]: %v", runErr)
	require.Contains(t, runErr.Error(), "for the life span duration, minimum: 1s, provided: 0s")
	require.DirExists(t, logs, "the ordinary CLI attached its file logger before the runner")
	require.NoDirExists(t, filepath.Join(base, "work", "db"), "refused before the node runner")
}
