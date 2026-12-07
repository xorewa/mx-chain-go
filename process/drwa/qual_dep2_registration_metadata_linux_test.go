//go:build linux

package drwa

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Ordinary descriptor and process metadata only. Do not use these values as
// a grant, sealed role, release manifest or process authorization.
func TestDep2RegistrationMetadataLifecycle(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Open(dir)
	require.NoError(t, err)
	fd := int(f.Fd())
	info, err := registrationSourceStat(fd)
	require.NoError(t, err)
	st, err := f.Stat()
	require.NoError(t, err)
	native := st.Sys().(*syscall.Stat_t)
	require.Equal(t, uint64(native.Dev), info.device)
	require.Equal(t, uint64(native.Ino), info.inode)
	require.Positive(t, info.mount)
	require.NoError(t, f.Close())
	closed, err := registrationSourceStat(int(f.Fd()))
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Zero(t, closed)

	// A truncated ordinary captured record is unavailable, not a process
	// start time. No such record is installed in a source or grant.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "stat"), []byte("1 (ordinary short record) S"), 0600))
	ticks, err := registrationSourceTicks(dir)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Zero(t, ticks)
}

func TestDep2RegistrationRoleConfigurationReadback(t *testing.T) {
	roles := []registrationSourceRole{{ID: "validator0"}}
	for i, dest := range []string{"0", "1", "2", "metachain"} {
		roles = append(roles, registrationSourceRole{
			ID:   fmt.Sprintf("observer%d", i),
			Argv: []string{"./node", "-destination-shard-as-observer", dest, "-rest-api-interface", fmt.Sprintf("127.0.0.1:%d", 18000+i)},
		})
	}
	for i, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
		role, port, err := registrationSourceSelect(roles, shard)
		require.NoError(t, err)
		require.Equal(t, roles[i+1], role)
		require.Equal(t, 18000+i, port)
	}
	// A normal deployment configuration cannot share a listen port between
	// two observers. This is configuration data only; no process is started.
	roles[2].Argv = append([]string(nil), roles[2].Argv...)
	roles[2].Argv[4] = roles[1].Argv[4]
	_, port, err := registrationSourceSelect(roles, 0)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Zero(t, port)
}
