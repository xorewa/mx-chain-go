package processing

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
)

func TestY05ConfiguredIdentityRefusesChangedFileKindAndSize(t *testing.T) {
	t.Run("symlink input", func(t *testing.T) {
		f, _ := qualD18StartupFactory(t)
		input := *f.drwaDeploymentIdentity
		link := filepath.Join(t.TempDir(), "identity")
		require.NoError(t, os.Symlink(input.Path, link))
		input.Path = link
		f.drwaDeploymentIdentity = &input
		identity, err := f.readConfiguredDRWAIdentity()
		require.Nil(t, identity)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
	t.Run("directory input", func(t *testing.T) {
		f, _ := qualD18StartupFactory(t)
		input := *f.drwaDeploymentIdentity
		input.Path = t.TempDir()
		f.drwaDeploymentIdentity = &input
		identity, err := f.readConfiguredDRWAIdentity()
		require.Nil(t, identity)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
	t.Run("oversized input", func(t *testing.T) {
		f, _ := qualD18StartupFactory(t)
		input := *f.drwaDeploymentIdentity
		path := filepath.Join(t.TempDir(), "identity")
		require.NoError(t, os.WriteFile(path, bytes.Repeat([]byte{1}, input.MaxBytes+1), 0600))
		input.Path = path
		f.drwaDeploymentIdentity = &input
		identity, err := f.readConfiguredDRWAIdentity()
		require.Nil(t, identity)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
}

func TestY05ConfiguredIdentityReadsActualProcfsInput(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("procfs is a Linux fixture")
	}
	t.Run("unreadable regular input", func(t *testing.T) {
		f, _ := qualD18StartupFactory(t)
		input := *f.drwaDeploymentIdentity
		input.Path = fmt.Sprintf("/proc/%d/mem", os.Getpid())
		f.drwaDeploymentIdentity = &input
		identity, err := f.readConfiguredDRWAIdentity()
		require.Nil(t, identity)
		require.ErrorIs(t, err, syscall.EIO)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
	t.Run("zero-length metadata with oversized content", func(t *testing.T) {
		f, _ := qualD18StartupFactory(t)
		input := *f.drwaDeploymentIdentity
		input.Path = fmt.Sprintf("/proc/%d/cmdline", os.Getpid())
		input.MaxBytes = 1
		input.MaxChainIDBytes = 1
		input.MaxHeaderBytes = 1
		f.drwaDeploymentIdentity = &input
		identity, err := f.readConfiguredDRWAIdentity()
		require.Nil(t, identity)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
}
