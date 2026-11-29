package common_test

import (
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z2OrdinarySystemConfigurationMissingFile(t *testing.T) {
	// A missing ordinary configuration document is a local input error.
	cfg, err := common.LoadSystemSmartContractsConfig(filepath.Join(t.TempDir(), "system.toml"))
	require.Error(t, err)
	require.Nil(t, cfg)
}
