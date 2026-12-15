package preprocess

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestX46EmergencyReadinessInstallsOnNativeSCRPreprocessor(t *testing.T) {
	args, _, _ := qualDRWASCRReceiverArgs(t)
	receiver, err := NewSmartContractResultPreprocessor(args)
	require.NoError(t, err)
	require.Nil(t, receiver.emergencyReady)
	ready := &x46EmergencyGate{final: true}
	require.NoError(t, receiver.InstallEmergencyReadiness(ready))
	require.Same(t, ready, receiver.emergencyReady)
	require.Error(t, receiver.InstallEmergencyReadiness(ready))
	require.Error(t, receiver.InstallEmergencyReadiness(nil))
}
