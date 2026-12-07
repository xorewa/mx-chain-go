//go:build linux

package drwa

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Configuration parsing only. These are labelled synthetic configuration
// rows, not process grants, deployment identity or role admission.
func TestQualR57RegistrationAckObserverConfiguration(t *testing.T) {
	roles := func() []registrationSourceRole {
		out := []registrationSourceRole{{ID: "validator0"}}
		for i, dest := range []string{"0", "1", "2", "metachain"} {
			out = append(out, registrationSourceRole{
				ID: fmt.Sprintf("observer%d", i),
				Argv: []string{"-destination-shard-as-observer", dest,
					"-rest-api-interface", fmt.Sprintf("127.0.0.1:%d", 21000+i)},
			})
		}
		return out
	}
	for i, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
		role, port, err := registrationSourceSelect(roles(), shard)
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("observer%d", i), role.ID)
		require.Equal(t, 21000+i, port)
	}
	for _, tc := range []struct {
		name string
		edit func([]registrationSourceRole)
	}{
		{"duplicate observer", func(r []registrationSourceRole) { r[2].ID = r[1].ID }},
		{"noncanonical observer", func(r []registrationSourceRole) { r[2].ID = "observer01" }},
		{"invalid observer", func(r []registrationSourceRole) { r[2].ID = "observerx" }},
		{"duplicate destination", func(r []registrationSourceRole) { r[2].Argv[1] = r[1].Argv[1] }},
		{"unsupported destination", func(r []registrationSourceRole) { r[2].Argv[1] = "3" }},
		{"nonlocal endpoint", func(r []registrationSourceRole) { r[2].Argv[3] = "localhost:21001" }},
		{"duplicate port", func(r []registrationSourceRole) { r[2].Argv[3] = r[1].Argv[3] }},
		{"malformed port", func(r []registrationSourceRole) { r[2].Argv[3] = "127.0.0.1:x" }},
		{"out-of-range port", func(r []registrationSourceRole) { r[2].Argv[3] = "127.0.0.1:65536" }},
		{"zero port", func(r []registrationSourceRole) { r[2].Argv[3] = "127.0.0.1:0" }},
		{"noncanonical port", func(r []registrationSourceRole) { r[2].Argv[3] = "127.0.0.1:021001" }},
		{"missing endpoint", func(r []registrationSourceRole) { r[2].Argv = r[2].Argv[:3] }},
		{"duplicate endpoint option", func(r []registrationSourceRole) {
			r[2].Argv = append(r[2].Argv, "-rest-api-interface", "127.0.0.1:21001")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := roles()
			tc.edit(input)
			_, port, err := registrationSourceSelect(input, 1)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			require.Zero(t, port)
		})
	}
}

func TestQualR57RegistrationAckUnusableFileMetadata(t *testing.T) {
	dir := t.TempDir()
	_, err := registrationSourceStat(-1)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	// Only malformed parser inputs, never a fabricated process identity.
	stat := filepath.Join(dir, "stat")
	for _, raw := range []string{"", "not a process record", "1 (truncated) R"} {
		require.NoError(t, os.WriteFile(stat, []byte(raw), 0600))
		ticks, err := registrationSourceTicks(dir)
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
		require.Zero(t, ticks)
	}
}
