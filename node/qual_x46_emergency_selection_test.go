package node

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestX46OrdinaryRunnerCannotSelectEmergencyPayer(t *testing.T) {
	missing, err := NewNodeRunnerWithDRWAC7AndEmergency(nil, nil, nil)
	require.Nil(t, missing)
	require.Error(t, err)
	cfg := &config.Configs{GeneralConfig: &config.Config{}}
	ordinary, err := NewNodeRunnerWithDRWAC7Sources(cfg, nil)
	require.NoError(t, err)
	require.Nil(t, ordinary.drwaEmergencyRoute)
	ordinaryExplicit, err := NewNodeRunnerWithDRWAC7AndEmergency(cfg, nil, nil)
	require.NoError(t, err)
	require.Nil(t, ordinaryExplicit.drwaEmergencyRoute)
	bad := &config.Configs{GeneralConfig: &config.Config{}}
	bad.GeneralConfig.GeneralSettings.DRWADeploymentIdentity = &config.DRWADeploymentIdentityConfig{}
	refused, err := NewNodeRunnerWithDRWAC7AndEmergency(bad, nil, nil)
	require.Nil(t, refused)
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	selected := &drwa.EmergencyRouteSelection{Payer: bytes.Repeat([]byte{0x5d}, 32)}
	selectedRunner, err := NewNodeRunnerWithDRWAC7AndEmergency(cfg, nil, selected)
	require.Nil(t, selectedRunner)
	require.ErrorIs(t, err, drwa.ErrEmergencyHead)
}
