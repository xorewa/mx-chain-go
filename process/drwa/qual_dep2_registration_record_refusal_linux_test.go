//go:build linux

package drwa

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A writable ordinary fixture is never a sealed release record, regardless
// of its JSON content. No live role, grant, or release is created.
func TestDep2RegistrationRecordRejectsUnsealedData(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Open(dir)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	info, err := registrationSourceStat(int(f.Fd()))
	require.NoError(t, err)
	require.False(t, info.readonly)
	path := filepath.Join(dir, "ordinary.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"label":"ordinary fixture"}`), 0600))
	require.NoError(t, os.Symlink("ordinary.json", filepath.Join(dir, "link.json")))
	for _, name := range []string{"ordinary.json", "absent.json", "link.json"} {
		var out struct {
			Label string `json:"label"`
		}
		data, err := registrationSourceRecord(int(f.Fd()), info.mount, name, &out)
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
		require.Nil(t, data)
		require.Empty(t, out.Label)
	}
}
