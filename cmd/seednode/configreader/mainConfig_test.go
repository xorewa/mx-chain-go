package configreader

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadMainConfigReadsOrdinarySeedConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte("[GeneralSettings]\nChainID = 'seed-fixture'\n"), 0600))
	cfg, err := LoadMainConfig(path)
	require.NoError(t, err)
	require.Equal(t, "seed-fixture", cfg.GeneralSettings.ChainID)
	require.NoError(t, os.Remove(path))
	cfg, err = LoadMainConfig(path)
	require.Error(t, err)
	require.Nil(t, cfg)
}
