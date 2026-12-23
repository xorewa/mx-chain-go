package systemSmartContracts

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type y20OrdinaryAllNamesDriver struct {
	*publicClassifier
	driven int
}

type y20EffectTokenDriver struct {
	*y20OrdinaryAllNamesDriver
	token      []byte
	found      bool
	lookups    int
	classified []byte
}

func (d *y20EffectTokenDriver) DRWAOpenEffectToken(_ state.AccountsAdapter, _ []byte) ([]byte, bool, error) {
	d.lookups++
	return bytes.Clone(d.token), d.found, nil
}

func (d *y20EffectTokenDriver) WithTokenClassification(accounts state.AccountsAdapter, token []byte,
	execute func(bool) (*vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error) {
	d.classified = bytes.Clone(token)
	return d.publicClassifier.WithTokenClassification(accounts, token, execute)
}

func (*y20OrdinaryAllNamesDriver) IsDRWARegistrationDriver(string) bool { return true }

func (d *y20OrdinaryAllNamesDriver) DriveDRWARegistration(state.AccountsAdapter, *vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) {
	d.driven++
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, 0, nil
}

func TestY20OrdinaryTokenCannotEnterAnyInstalledDriverName(t *testing.T) {
	for _, tc := range []struct {
		name            string
		args            [][]byte
		classifications int
	}{
		{"DRWAReplicateBootstrapState", [][]byte{[]byte("ORD-abcdef")}, 1},
		{"DRWARedriveBootstrapState", [][]byte{[]byte("ORD-abcdef"), {0, 0, 0, 0}}, 1},
		{"DRWAReplicateActivationState", [][]byte{[]byte("ORD-abcdef")}, 1},
		{"DRWARedriveActivationState", [][]byte{[]byte("ORD-abcdef"), {0, 0, 0, 0}}, 1},
		{"DRWAAcknowledgePhase", [][]byte{[]byte("CEB"), []byte("CLOSURE_ACK"), []byte("ORD-abcdef")}, 1},
		{"DRWAOpenRegistrationReadiness", [][]byte{[]byte("ORD-abcdef")}, 1},
		{"DRWARedriveRegistryDelta", [][]byte{[]byte("ORD-abcdef"), {0, 0, 0, 0}}, 1},
		{"DRWAInstallProgramAuthority", [][]byte{[]byte("ORD-abcdef"), []byte("proof")}, 1},
		{"DRWAAcknowledgeAdminEffect", [][]byte{bytes.Repeat([]byte{1}, 32), {0, 0, 0, 0}, []byte("evidence")}, 0},
		{"DRWARedriveAdminEffect", [][]byte{bytes.Repeat([]byte{1}, 32), {0, 0, 0, 0}}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := &y20OrdinaryAllNamesDriver{publicClassifier: &publicClassifier{}}
			args := createDefaultEeiArgs()
			args.DRWAClassifier = owner
			host, err := NewVMContext(args)
			require.NoError(t, err)
			input := &vmcommon.ContractCallInput{RecipientAddr: core.ESDTSCAddress, Function: tc.name,
				VMInput: vmcommon.VMInput{Arguments: tc.args}}
			_, taken, err := host.driveDRWARegistration(input)
			require.NoError(t, err)
			require.False(t, taken)
			require.Equal(t, tc.classifications, owner.publicClassifier.calls)
			require.Zero(t, owner.driven)
		})
	}
}

func TestY20AdminEffectDriverClassifiesItsCommittedToken(t *testing.T) {
	owner := &y20EffectTokenDriver{y20OrdinaryAllNamesDriver: &y20OrdinaryAllNamesDriver{
		publicClassifier: &publicClassifier{regulated: true}}, token: []byte("TOKEN-abcdef"), found: true}
	args := createDefaultEeiArgs()
	args.DRWAClassifier = owner
	host, err := NewVMContext(args)
	require.NoError(t, err)
	input := &vmcommon.ContractCallInput{RecipientAddr: core.ESDTSCAddress, Function: "DRWAAcknowledgeAdminEffect",
		VMInput: vmcommon.VMInput{Arguments: [][]byte{bytes.Repeat([]byte{1}, 32), {0, 0, 0, 0}, []byte("evidence")}}}
	_, taken, err := host.driveDRWARegistration(input)
	require.NoError(t, err)
	require.True(t, taken)
	require.Equal(t, 1, owner.lookups)
	require.Equal(t, []byte("TOKEN-abcdef"), owner.classified)
	require.Equal(t, 1, owner.driven)
}
