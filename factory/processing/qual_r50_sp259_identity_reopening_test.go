package processing

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

// Existing synthetic original/persisted startup fixture, actual native
// identity LevelDB. These are local owner reopenings, not a process launch,
// a new recovery mode, a trust decision, or a network checkpoint import.
func TestQualR50SP259RetainedIdentityTwoReopenings(t *testing.T) {
	f, identity := sp259CommittedGenesis(t)
	startup := f.drwaInitialProgrammeStartup
	path := startup.OriginalDatabasePath
	unitPath, err := drwaIdentityPath(path)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(path, drwa.DeploymentIdentityRecord), unitPath)
	read := func() (raw, commitment []byte) {
		t.Helper()
		db, err := leveldb.OpenFile(unitPath, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
		require.NoError(t, err)
		raw, err = db.Get([]byte(drwa.DeploymentIdentityRecord), nil)
		require.NoError(t, err)
		commitment, err = db.Get([]byte(drwaStartupCommitmentKey), nil)
		require.NoError(t, err)
		require.NoError(t, db.Close())
		return bytes.Clone(raw), bytes.Clone(commitment)
	}
	original, commitment := read()
	require.Equal(t, identity.Raw(), original)
	require.NotEmpty(t, commitment)
	for range 2 {
		require.NoError(t, CheckDRWARestartIdentity(path, f.drwaDeploymentIdentity, startup, f.drwaInitialProgrammeCompanion, &f.config))
		unit, err := f.openConfiguredDRWAIdentity()
		require.NoError(t, err)
		require.Equal(t, identity.Domain(), unit.Domain())
		require.NoError(t, unit.Close())
		require.Nil(t, unit.Domain())
		got, retained := read()
		require.Equal(t, original, got)
		require.Equal(t, commitment, retained)
	}
	t.Logf("native retained identity bytes=%d startup commitment bytes=%d; two owner reopenings", len(original), len(commitment))
}
