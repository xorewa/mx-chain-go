//go:build linux

package processing

import (
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func openSyntheticOriginalOutput(t *testing.T, path string, role uint32, fresh bool) *syntheticDRWAProvenanceFixture {
	t.Helper()
	f := newSyntheticDRWAProvenance(t, path, role)
	mode := qualA77IdentityFresh(f.identity)
	mode.freshGenesis = fresh
	mode.startupCommitment = f.db.values[drwaStartupCommitmentKey]
	var owner drwaIdentityLifecycle
	var err error
	f.unit, err = owner.open(path, qualA77IdentityParameters(), f.identity, mode)
	require.NoError(t, err)
	t.Cleanup(func() {
		if !f.unit.closed {
			require.NoError(t, f.unit.Close())
		}
	})
	return f
}

func publishSyntheticOriginalOutput(f *syntheticDRWAProvenanceFixture, checkpoint func(string) error) error {
	return f.unit.owner.publishOriginalGeneration(f.identity, f.expected, f.db.values[drwaOriginalGenerationProvenanceKey],
		f.m, f.h, checkpoint)
}

func syntheticOriginalOutputPath(t *testing.T, path string) string {
	t.Helper()
	dir, err := drwaIdentityPath(path)
	require.NoError(t, err)
	return filepath.Join(dir, drwaOriginalGenerationProvenanceKey)
}

func requireNoSyntheticOutput(t *testing.T, path string) {
	t.Helper()
	_, err := os.Lstat(path)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func assertSyntheticOriginalOutput(t *testing.T, f *syntheticDRWAProvenanceFixture) {
	t.Helper()
	path := syntheticOriginalOutputPath(t, f.expected.originalDatabasePath)
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular())
	require.Equal(t, os.FileMode(0400), info.Mode().Perm())
	var stat unix.Stat_t
	require.NoError(t, unix.Lstat(path, &stat))
	require.EqualValues(t, 1, stat.Nlink)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, f.db.values[drwaOriginalGenerationProvenanceKey], raw)
	observation, err := f.unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
	require.NoError(t, err)
	require.NotEmpty(t, observation.raw)
}

func TestDRWAOriginalOutputPublish(t *testing.T) {
	for _, tc := range []struct {
		name string
		role uint32
	}{{"shard", 1}, {"meta", core.MetachainShardId}} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := openSyntheticOriginalOutput(t, path, tc.role, true)
			require.NoError(t, publishSyntheticOriginalOutput(f, nil))
			assertSyntheticOriginalOutput(t, f)
			require.ErrorIs(t, publishSyntheticOriginalOutput(f, nil), os.ErrExist)
			require.NoError(t, f.unit.Close())
			reopened := openSyntheticOriginalOutput(t, path, tc.role, false)
			assertSyntheticOriginalOutput(t, reopened)
			require.ErrorIs(t, publishSyntheticOriginalOutput(reopened, nil), drwa.ErrDeploymentIdentity)
		})
	}
}

func TestDRWAOriginalOutputPreflight(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*testing.T, *syntheticDRWAProvenanceFixture)
		want error
	}{
		{"empty record", func(_ *testing.T, f *syntheticDRWAProvenanceFixture) {
			f.db.values[drwaOriginalGenerationProvenanceKey] = nil
		}, errDRWAProvenanceTorn},
		{"oversize record", func(_ *testing.T, f *syntheticDRWAProvenanceFixture) {
			f.db.values[drwaOriginalGenerationProvenanceKey] = make([]byte, drwaOriginalGenerationMaxBytes()+1)
		}, errDRWAProvenanceOversize},
		{"malformed record", func(_ *testing.T, f *syntheticDRWAProvenanceFixture) {
			f.db.values[drwaOriginalGenerationProvenanceKey] = []byte{0x0a, 4, 'v'}
		}, errDRWAProvenanceTorn},
		{"retained identity changed", func(t *testing.T, f *syntheticDRWAProvenanceFixture) {
			require.NoError(t, f.unit.db.Put([]byte(drwa.DeploymentIdentityRecord), []byte("different")))
		}, errDRWAProvenanceMismatch},
		{"retained commitment changed", func(t *testing.T, f *syntheticDRWAProvenanceFixture) {
			require.NoError(t, f.unit.db.Put([]byte(drwaStartupCommitmentKey), []byte("different")))
		}, errDRWAProvenanceMismatch},
		{"startup coordinates changed", func(_ *testing.T, f *syntheticDRWAProvenanceFixture) {
			f.expected.originalDatabasePath += "-different"
		}, errDRWAProvenanceMismatch},
		{"legacy capture", func(t *testing.T, f *syntheticDRWAProvenanceFixture) {
			require.NoError(t, f.unit.db.Put([]byte(drwaOriginalGenerationProvenanceKey), []byte("legacy")))
		}, drwa.ErrDeploymentIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := openSyntheticOriginalOutput(t, path, 1, true)
			tc.edit(t, f)
			require.ErrorIs(t, publishSyntheticOriginalOutput(f, nil), tc.want)
			requireNoSyntheticOutput(t, syntheticOriginalOutputPath(t, path))
		})
	}
}

func TestDRWAOriginalOutputExistingEntries(t *testing.T) {
	for _, kind := range []string{"regular", "symlink", "hardlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := openSyntheticOriginalOutput(t, path, 1, true)
			final := syntheticOriginalOutputPath(t, path)
			other := filepath.Join(t.TempDir(), "outside")
			value := []byte("pre-existing entry")
			require.NoError(t, os.WriteFile(other, value, 0600))
			readable := final
			switch kind {
			case "regular":
				require.NoError(t, os.WriteFile(final, value, 0600))
			case "symlink":
				require.NoError(t, os.Symlink(other, final))
			case "hardlink":
				require.NoError(t, os.Link(other, final))
			case "directory":
				require.NoError(t, os.Mkdir(final, 0700))
				readable = filepath.Join(final, drwaOriginalGenerationProvenanceKey)
				require.NoError(t, os.WriteFile(readable, value, 0600))
			}
			before, err := os.Lstat(final)
			require.NoError(t, err)
			require.ErrorIs(t, publishSyntheticOriginalOutput(f, nil), os.ErrExist)
			after, err := os.Lstat(final)
			require.NoError(t, err)
			require.True(t, os.SameFile(before, after))
			got, err := os.ReadFile(readable)
			require.NoError(t, err)
			require.Equal(t, value, got)
		})
	}
	for _, late := range []bool{false, true} {
		name := "existing directory symlink"
		if late {
			name = "target arrives after staging"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := openSyntheticOriginalOutput(t, path, 1, true)
			dir, other := syntheticOriginalOutputPath(t, path), t.TempDir()
			if !late {
				require.NoError(t, os.Symlink(other, dir))
			}
			err := publishSyntheticOriginalOutput(f, func(step string) error {
				if late && step == "stage verified" {
					require.NoError(t, os.Symlink(other, dir))
				}
				return nil
			})
			require.ErrorIs(t, err, os.ErrExist)
			target, err := os.Readlink(dir)
			require.NoError(t, err)
			require.Equal(t, other, target)
			entries, err := os.ReadDir(other)
			require.NoError(t, err)
			require.Empty(t, entries)
		})
	}
}

func TestDRWAOriginalOutputSubstitution(t *testing.T) {
	for _, kind := range []string{"ancestor symlink before staging", "ancestor replacement before placement", "content mismatch after link"} {
		t.Run(kind, func(t *testing.T) {
			parent := filepath.Join(t.TempDir(), "parent")
			path := filepath.Join(parent, "chain")
			f := openSyntheticOriginalOutput(t, path, 1, true)
			dir := syntheticOriginalOutputPath(t, path)
			outside := t.TempDir()
			member := filepath.Join(outside, "member")
			require.NoError(t, os.WriteFile(member, []byte("untouched"), 0600))
			substitute := func(symlink bool) {
				require.NoError(t, os.Rename(parent, parent+".old"))
				if symlink {
					require.NoError(t, os.Symlink(outside, parent))
				} else {
					require.NoError(t, os.MkdirAll(filepath.Dir(dir), 0700))
				}
				deferRestore := func() {
					if symlink {
						require.NoError(t, os.Remove(parent))
					} else {
						require.NoError(t, os.RemoveAll(parent))
					}
					require.NoError(t, os.Rename(parent+".old", parent))
				}
				t.Cleanup(deferRestore)
			}
			if kind == "ancestor symlink before staging" {
				substitute(true)
			}
			err := publishSyntheticOriginalOutput(f, func(step string) error {
				if kind == "ancestor replacement before placement" && step == "stage verified" {
					substitute(false)
				}
				if kind == "content mismatch after link" && step == "identity directory synced" {
					corrupt := append([]byte(nil), f.db.values[drwaOriginalGenerationProvenanceKey]...)
					corrupt[len(corrupt)-1] ^= 1
					require.NoError(t, os.Chmod(dir, 0600))
					require.NoError(t, os.WriteFile(dir, corrupt, 0600))
				}
				return nil
			})
			require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
			if strings.HasPrefix(kind, "ancestor") {
				requireNoSyntheticOutput(t, dir)
				requireNoSyntheticOutput(t, strings.Replace(dir, parent, parent+".old", 1))
			} else {
				require.NoError(t, f.unit.Close())
				reopened := openSyntheticOriginalOutput(t, path, 1, false)
				_, readErr := reopened.unit.readOriginalGenerationProvenance(reopened.expected, reopened.m, reopened.h)
				require.ErrorIs(t, readErr, errDRWAProvenanceMismatch)
			}
			got, err := os.ReadFile(member)
			require.NoError(t, err)
			require.Equal(t, []byte("untouched"), got)
		})
	}
}

func drwaOriginalOutputSteps() []string {
	return []string{"stage created", "stage written", "stage synced", "stage verified", "before placement",
		"set linked", "identity directory synced", "set verified"}
}

func TestDRWAOriginalOutputFaultBoundaries(t *testing.T) {
	for _, step := range drwaOriginalOutputSteps() {
		t.Run(step, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := openSyntheticOriginalOutput(t, path, 1, true)
			fault := errors.New("injected original-output failure")
			require.ErrorIs(t, publishSyntheticOriginalOutput(f, func(current string) error {
				if current == step {
					return fault
				}
				return nil
			}), fault)
			dir := syntheticOriginalOutputPath(t, path)
			switch step {
			case "set linked", "identity directory synced", "set verified":
				require.NoError(t, f.unit.Close())
				assertSyntheticOriginalOutput(t, openSyntheticOriginalOutput(t, path, 1, false))
			default:
				requireNoSyntheticOutput(t, dir)
			}
			stages, err := filepath.Glob(filepath.Join(filepath.Dir(dir), ".drwa-original-output-*"))
			require.NoError(t, err)
			require.Empty(t, stages)
			require.Nil(t, f.unit.Domain())
			require.ErrorIs(t, publishSyntheticOriginalOutput(f, nil), drwa.ErrDeploymentIdentity)
		})
	}
}

func TestDRWAOriginalOutputCrashBoundaries(t *testing.T) {
	for _, step := range drwaOriginalOutputSteps() {
		t.Run(step, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			cmd := exec.Command(os.Args[0], "-test.run=^TestDRWAOriginalOutputCrashChild$")
			cmd.Env = append(os.Environ(), "DRWA_X20_CRASH_PATH="+path, "DRWA_X20_CRASH_STEP="+step)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit, "%s", out)
			require.Equal(t, 42, exit.ExitCode(), "%s", out)
			f := openSyntheticOriginalOutput(t, path, 1, false)
			switch step {
			case "set linked", "identity directory synced", "set verified":
				assertSyntheticOriginalOutput(t, f)
			default:
				requireNoSyntheticOutput(t, syntheticOriginalOutputPath(t, path))
				_, err = f.unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
				require.ErrorIs(t, err, errDRWAProvenanceMissing)
			}
		})
	}
}

func TestDRWAOriginalOutputCrashChild(t *testing.T) {
	path := os.Getenv("DRWA_X20_CRASH_PATH")
	if path == "" {
		return
	}
	f := openSyntheticOriginalOutput(t, path, 1, true)
	step := os.Getenv("DRWA_X20_CRASH_STEP")
	require.NoError(t, publishSyntheticOriginalOutput(f, func(current string) error {
		if current == step {
			os.Exit(42) // no defers, rollback, DB close or orderly shutdown
		}
		return nil
	}))
	t.Fatal("crash boundary was not reached")
}

func TestDRWAOriginalOutputDirectoryBindingRefusals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	f := openSyntheticOriginalOutput(t, path, 1, true)
	root := f.unit.originalOutput
	identityPath := filepath.Dir(syntheticOriginalOutputPath(t, path))

	_, err := pinDRWAOriginalOutput(identityPath, nil)
	require.ErrorIs(t, err, errDRWAProvenanceMissing)
	_, err = pinDRWAOriginalOutput(filepath.Join(t.TempDir(), "missing"), root.identity)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = pinDRWAOriginalOutput(t.TempDir(), root.identity)
	require.ErrorIs(t, err, errDRWAProvenanceMismatch)

}

func TestDRWAOriginalOutputLateFaultPreservesCompetingStage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	f := openSyntheticOriginalOutput(t, path, 1, true)
	final := syntheticOriginalOutputPath(t, path)
	stage := filepath.Join(filepath.Dir(final), drwaOutputStagePrefix+rand.Text())
	fault := errors.New("failure before post-link readback")
	err := publishSyntheticOriginalOutput(f, func(step string) error {
		if step == "set linked" {
			require.NoError(t, os.Mkdir(stage, 0700))
			return fault
		}
		return nil
	})
	require.ErrorIs(t, err, fault)
	require.Nil(t, f.unit.Domain())
	require.NoError(t, f.unit.Close())
	assertSyntheticOriginalOutput(t, openSyntheticOriginalOutput(t, path, 1, false))
	entries, err := os.ReadDir(stage)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestDRWAOriginalOutputFinalNameSwap(t *testing.T) {
	for _, step := range []string{"identity directory synced", "set verified"} {
		t.Run(step, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := openSyntheticOriginalOutput(t, path, 1, true)
			final := syntheticOriginalOutputPath(t, path)
			outside := t.TempDir()
			moved := final + ".held"
			err := publishSyntheticOriginalOutput(f, func(current string) error {
				if current == step {
					require.NoError(t, os.Rename(final, moved))
					require.NoError(t, os.Symlink(outside, final))
				}
				return nil
			})
			require.ErrorIs(t, err, errDRWAProvenanceTorn)
			link, err := os.Readlink(final)
			require.NoError(t, err)
			require.Equal(t, outside, link)
			entries, err := os.ReadDir(outside)
			require.NoError(t, err)
			require.Empty(t, entries)
			stored, err := os.ReadFile(moved)
			require.NoError(t, err)
			require.Equal(t, f.db.values[drwaOriginalGenerationProvenanceKey], stored)
		})
	}
}
