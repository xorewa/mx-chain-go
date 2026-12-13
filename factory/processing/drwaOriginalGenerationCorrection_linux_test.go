//go:build linux

package processing

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalOutputExactRecordMembership(t *testing.T) {
	for _, step := range []string{"anonymous stage", "identity directory synced", "retained reader"} {
		t.Run(step, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := openSyntheticOriginalOutput(t, path, 1, true)
			final := syntheticOriginalOutputPath(t, path)
			valid := f.db.values[drwaOriginalGenerationProvenanceKey]
			extra := append(append([]byte(nil), valid...), 0x0a, 1, 'x')
			if step == "anonymous stage" {
				f.db.values[drwaOriginalGenerationProvenanceKey] = extra
				require.ErrorIs(t, publishSyntheticOriginalOutput(f, nil), errDRWAProvenanceTorn)
				requireNoSyntheticOutput(t, final)
				return
			}
			appendField := func() {
				require.NoError(t, os.Chmod(final, 0600))
				require.NoError(t, os.WriteFile(final, extra, 0600))
			}
			err := publishSyntheticOriginalOutput(f, func(current string) error {
				if current == step {
					appendField()
				}
				return nil
			})
			if step == "retained reader" {
				require.NoError(t, err)
				appendField()
				_, err = f.unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
			} else {
				require.ErrorIs(t, err, errDRWAProvenanceTorn)
				require.NoError(t, f.unit.Close())
				reopened := openSyntheticOriginalOutput(t, path, 1, false)
				_, err = reopened.unit.readOriginalGenerationProvenance(reopened.expected, reopened.m, reopened.h)
			}
			require.ErrorIs(t, err, errDRWAProvenanceTorn)
			actual, readErr := os.ReadFile(final)
			require.NoError(t, readErr)
			require.Equal(t, extra, actual, "the reader must preserve the rejected evidence")
		})
	}
}

func TestDRWAOriginalOutputManagedRestartAfterCaptureCrash(t *testing.T) {
	for _, mode := range []string{"private stage", "published set", "invalid retained identity"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			stageStep := "stage verified"
			if mode == "published set" {
				stageStep = "set linked"
			}
			child := exec.Command(os.Args[0], "-test.run=^TestDRWAOriginalOutputCrashChild$")
			child.Env = append(os.Environ(), "DRWA_X20_CRASH_PATH="+path, "DRWA_X20_CRASH_STEP="+stageStep)
			out, err := child.CombinedOutput()
			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit, "%s", out)
			require.Equal(t, 42, exit.ExitCode(), "%s", out)

			final := syntheticOriginalOutputPath(t, path)
			parent := filepath.Dir(final)
			fixture := newSyntheticDRWAProvenance(t, path, 1)
			stages, globErr := filepath.Glob(filepath.Join(parent, drwaOutputStagePrefix+"*"))
			require.NoError(t, globErr)
			require.Empty(t, stages, "an interrupted anonymous file has no staging name")
			// Exercise restart with synthetic residue from the former named path.
			stage := filepath.Join(parent, drwaOutputStagePrefix+rand.Text())
			require.NoError(t, os.Mkdir(stage, 0700))
			require.NoError(t, os.WriteFile(filepath.Join(stage, drwa.DeploymentIdentityRecord), fixture.identity.Raw(), 0600))
			unrecognized := filepath.Join(parent, drwaOutputStagePrefix+rand.Text())
			require.NoError(t, os.Mkdir(unrecognized, 0700))
			require.NoError(t, os.WriteFile(filepath.Join(unrecognized, "foreign"), []byte("preserve"), 0600))
			if mode == "invalid retained identity" {
				params := qualA77IdentityParameters()
				db, err := database.NewLevelDB(parent, params.BatchDelaySeconds, params.MaxBatchSize, params.MaxOpenFiles, params.BloomFilterBitsPerKey)
				require.NoError(t, err)
				require.NoError(t, db.Put([]byte(drwa.DeploymentIdentityRecord), []byte("wrong generation")))
				require.NoError(t, db.Close())
			}

			factory, _, accounts := sp259GenesisPreparationFixture(t)
			factory.coreData = &qualD18Core{path: path, chain: fixture.expected.chainID}
			identity, startup := factory.drwaDeploymentIdentity, factory.drwaInitialProgrammeStartup
			require.NoError(t, os.WriteFile(identity.Path, fixture.identity.Raw(), 0600))
			digest := sha256.Sum256(fixture.identity.Raw())
			identity.SHA256 = hex.EncodeToString(digest[:])
			startup.OriginalDatabasePath = path
			startup.SelectedConfiguration = fixture.expected.originalConfig.Clone()
			startup.RecordDigest = startup.SelectedConfiguration.RecordDigest
			startup.ReleaseBinary = startup.SelectedConfiguration.ReleaseBinary
			accounts.RootHashCalled = func() ([]byte, error) {
				t.Fatal("retained state must refuse fresh genesis before touching the account root")
				return nil, nil
			}

			holder, err := NewManagedProcessComponents(factory)
			require.NoError(t, err)
			require.ErrorIs(t, holder.Create(), drwa.ErrDeploymentIdentity)
			require.Nil(t, holder.processComponents)
			require.Nil(t, factory.drwaIdentityOwner.unit)
			require.NoError(t, holder.Close())
			require.FileExists(t, filepath.Join(unrecognized, "foreign"))
			if mode == "invalid retained identity" {
				require.DirExists(t, stage)
				requireNoSyntheticOutput(t, final)
				return
			}
			require.DirExists(t, stage)
			reopened := openSyntheticOriginalOutput(t, path, 1, false)
			if mode == "published set" {
				assertSyntheticOriginalOutput(t, reopened)
			} else {
				requireNoSyntheticOutput(t, final)
				_, err = reopened.unit.readOriginalGenerationProvenance(reopened.expected, reopened.m, reopened.h)
				require.ErrorIs(t, err, errDRWAProvenanceMissing)
			}
		})
	}
}
