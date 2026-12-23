package systemSmartContracts

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

type y20OrdinaryPhaseAckDriver struct {
	*publicClassifier
	classified       []byte
	nativeLookup     []byte
	nativeRegistered bool
	nativeErr        error
	driven           int
}

func (d *y20OrdinaryPhaseAckDriver) WithTokenClassification(accounts state.AccountsAdapter, token []byte,
	execute func(bool) (*vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error) {
	d.classified = bytes.Clone(token)
	return d.publicClassifier.WithTokenClassification(accounts, token, execute)
}

func (d *y20OrdinaryPhaseAckDriver) HasDRWANativeRegistration(_ state.AccountsAdapter, token []byte) (bool, error) {
	d.nativeLookup = bytes.Clone(token)
	return d.nativeRegistered, d.nativeErr
}

func (*y20OrdinaryPhaseAckDriver) IsDRWARegistrationDriver(name string) bool {
	return name == "DRWAAcknowledgePhase"
}

func (d *y20OrdinaryPhaseAckDriver) DriveDRWARegistration(_ state.AccountsAdapter, _ *vmcommon.ContractCallInput,
	available uint64) (*vmcommon.VMOutput, uint64, error) {
	d.driven++
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, available - 23, nil
}

func TestY20OrdinaryPhaseAckConfiguredNodeMatchesUpstream(t *testing.T) {
	upstream := y20OrdinaryPhaseAckCall(t, createDefaultEeiArgs())
	owner := &y20OrdinaryPhaseAckDriver{publicClassifier: &publicClassifier{}}
	args := createDefaultEeiArgs()
	args.DRWAClassifier = owner
	node := y20OrdinaryPhaseAckCall(t, args)
	t.Logf("Y20_NODE_PHASE_ACK=%s", node)
	require.Equal(t, string(upstream), string(node), "return code, text, gas, refund, logs and state match upstream")
	require.Equal(t, []byte("ORD-abcdef"), owner.classified)
	require.Equal(t, []byte("ORD-abcdef"), owner.nativeLookup)
	require.Zero(t, owner.driven, "ordinary token never reaches the DRWA phase source")
}

func TestY20PhaseAckRegulatedAndUnresolvedClassification(t *testing.T) {
	t.Run("regulated reaches the priced driver", func(t *testing.T) {
		owner := &y20OrdinaryPhaseAckDriver{publicClassifier: &publicClassifier{regulated: true}}
		args := createDefaultEeiArgs()
		args.DRWAClassifier = owner
		var output vmcommon.VMOutput
		require.NoError(t, json.Unmarshal(y20OrdinaryPhaseAckCall(t, args), &output))
		require.Equal(t, vmcommon.Ok, output.ReturnCode)
		require.EqualValues(t, 977, output.GasRemaining)
		require.Equal(t, 1, owner.driven)
		require.Empty(t, owner.nativeLookup)
	})
	t.Run("native registration before projection reaches the priced driver", func(t *testing.T) {
		owner := &y20OrdinaryPhaseAckDriver{publicClassifier: &publicClassifier{}, nativeRegistered: true}
		args := createDefaultEeiArgs()
		args.DRWAClassifier = owner
		var output vmcommon.VMOutput
		require.NoError(t, json.Unmarshal(y20OrdinaryPhaseAckCall(t, args), &output))
		require.Equal(t, vmcommon.Ok, output.ReturnCode)
		require.EqualValues(t, 977, output.GasRemaining)
		require.Equal(t, []byte("ORD-abcdef"), owner.nativeLookup)
		require.Equal(t, 1, owner.driven)
	})
	t.Run("unresolved classification never reaches the driver", func(t *testing.T) {
		cause := errors.New("classification unavailable")
		owner := &y20OrdinaryPhaseAckDriver{publicClassifier: &publicClassifier{classifyErr: cause}}
		args := createDefaultEeiArgs()
		args.DRWAClassifier = owner
		var output vmcommon.VMOutput
		require.NoError(t, json.Unmarshal(y20OrdinaryPhaseAckCall(t, args), &output))
		require.Equal(t, vmcommon.ExecutionFailed, output.ReturnCode)
		require.Zero(t, owner.driven)
	})
	t.Run("native association read failure never reaches the driver", func(t *testing.T) {
		cause := errors.New("native association unavailable")
		owner := &y20OrdinaryPhaseAckDriver{publicClassifier: &publicClassifier{}, nativeErr: cause}
		args := createDefaultEeiArgs()
		args.DRWAClassifier = owner
		var output vmcommon.VMOutput
		require.NoError(t, json.Unmarshal(y20OrdinaryPhaseAckCall(t, args), &output))
		require.Equal(t, vmcommon.ExecutionFailed, output.ReturnCode)
		require.Zero(t, owner.driven)
	})
}
