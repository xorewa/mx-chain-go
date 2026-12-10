package main

import (
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// With the ordinary CLI's absent record, the configuration bytes and the
// absence of a DRWA genesis input are preserved.
func TestQualR50SP264OrdinaryStartupHasNoProfile(t *testing.T) {
	cfg := &config.Configs{GeneralConfig: &config.Config{}}
	cfg.GeneralConfig.GeneralSettings.ChainID = "ordinary"
	before, err := json.Marshal(cfg)
	require.NoError(t, err)
	record, err := readDRWAStartupRecord("")
	require.NoError(t, err)
	require.Nil(t, record)
	require.NoError(t, bindDRWAStartupRecord(cfg, record))
	require.Nil(t, cfg.DRWAInitialProgrammeStartup)
	after, err := json.Marshal(cfg)
	require.NoError(t, err)
	require.Equal(t, before, after)
}
