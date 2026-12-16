package node

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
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

func TestX39A2012RunnerRejectsPrivateInputsWithoutC7Source(t *testing.T) {
	cfg := &config.Configs{GeneralConfig: &config.Config{}}
	in := &drwa.NativePrivateProducerInputs{RequalificationClass: []byte("SYNTHETIC-TEST class")}
	runner, err := NewNodeRunnerWithDRWAC7PrivateInputs(cfg, nil, in)
	require.Nil(t, runner)
	require.ErrorIs(t, err, drwa.ErrNativePrivateProducerInputs)
	runner, err = NewNodeRunnerWithDRWAC7PrivateInputs(cfg, &x39A2012C7Source{}, in)
	require.NoError(t, err)
	in.RequalificationClass[0] ^= 1
	require.Equal(t, []byte("SYNTHETIC-TEST class"), runner.drwaPrivateProducerInputs.RequalificationClass)
}

type x39A2012C7Source struct{}

func (*x39A2012C7Source) IsInterfaceNil() bool { return false }
func (*x39A2012C7Source) VerifyC7Appointment(*config.DRWAInitialProgrammeStartup) error {
	return drwa.ErrNativeC7Binding
}
func (*x39A2012C7Source) C7MetachainInception(*drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error) {
	return nil, drwa.ErrNativeC7Binding
}
func (*x39A2012C7Source) C7ShardEffectivity(uint32, state.AccountsAdapter) (drwa.RootEffectivityReader, error) {
	return nil, drwa.ErrNativeC7Binding
}
