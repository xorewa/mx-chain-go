package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
)

// Lane T coverage (Contract §6): two refusal branches of startNodeRunner on
// 7e8b824dd5 (cmd/node/main.go L130–132 and L139–141) driven through the real
// CLI. Fixtures reuse the ordinary pre-provider fixture (sp259OrdinaryFixture),
// whose native refusal stops before any provider, store or node start.
//
// Expected behaviour, fixed first:
//   - L139–141: a node configuration that declares initial DRWA programme
//     inputs without a startup record is refused with errDRWAOriginalProvenance
//     (bindDRWAStartupRecord, drwaStartupRecord.go L310–313) before any store is
//     opened; the refusal is returned by startNodeRunner itself.
//   - L130–132: on the ordinary (no startup record) path with --log-save, an
//     invalid file-log life span is refused by the logger's own argument check
//     (mx-chain-logger-go v1.2.0 file/fileLogging.go L173–177, minimum 1 s) and
//     startNodeRunner returns that error before NewNodeRunner. This is upstream
//     v2.1.9's order and result for the same input (its startNodeRunner returns
//     the ChangeFileLifeSpan error before applyFlags); no store is opened.

func TestQualLanetCovStartNodeRunnerDeclaredProgrammeWithoutRecord(t *testing.T) {
	dir := sp259OrdinaryFixture(t, nil)
	path := filepath.Join(dir, "config.toml")
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	// One declared, empty initial-programme input: the declaration alone is
	// what the rule refuses without a startup record.
	declared := string(body) + "\n[[GeneralSettings.DRWAInitialProgrammeInputs]]\n"
	require.NoError(t, os.WriteFile(path, []byte(declared), 0600))
	tree, err := toml.LoadFile(path)
	require.NoError(t, err)
	require.True(t, tree.Has("GeneralSettings.DRWAInitialProgrammeInputs"), "fixture declares the input")

	err = sp259OrdinaryRunCLI(t, dir)
	require.ErrorIs(t, err, errDRWAOriginalProvenance)
	require.NoDirExists(t, filepath.Join(dir, "db"), "refused before any store is opened")
	require.NoDirExists(t, filepath.Join(dir, "logs"), "no file logger without --log-save")
}

func TestQualLanetCovStartNodeRunnerInvalidLogLifeSpan(t *testing.T) {
	// File logging redirects process stderr: run the CLI in a bounded child,
	// as TestQualSP259OrdinaryCLIFileLoggerLifecycle does.
	const childEnv = "QUAL_LANET_COV_LOG_LIFESPAN_CHILD"
	if os.Getenv(childEnv) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestQualLanetCovStartNodeRunnerInvalidLogLifeSpan$", "-test.v")
		cmd.Env = append(os.Environ(), childEnv+"=1")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		require.True(t, strings.Contains(string(out), "--- PASS: TestQualLanetCovStartNodeRunnerInvalidLogLifeSpan"), "%s", out)
		return
	}
	dir := sp259OrdinaryFixture(t, func(tree *toml.Tree) {
		tree.Set("Logs.LogFileLifeSpanInSec", int64(0))
		tree.Set("Logs.LogFileLifeSpanInMB", int64(1))
	})
	err := sp259OrdinaryRunCLI(t, dir, "--"+logSaveFile.Name)
	require.Error(t, err)
	require.Contains(t, err.Error(), "for the life span duration, minimum: 1s, provided: 0s")
	require.NoDirExists(t, filepath.Join(dir, "db"), "refused before NewNodeRunner opens any store")
}
