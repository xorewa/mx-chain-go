package systemSmartContracts

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC-FIXTURE: an ordinary token must not enter a DRWA driver by name alone.
type y05NameOnlyDriver struct {
	*publicClassifier
	classified int
	driven     int
}

// SYNTHETIC-FIXTURE: the native association reader can return a deterministic
// malformed-record cause, distinct from an unavailable local store.
func TestY05SyntheticMalformedNativeAssociationKeepsDeterministicClass(t *testing.T) {
	cause := errors.New("synthetic committed malformed association")
	owner := &y20OrdinaryPhaseAckDriver{publicClassifier: &publicClassifier{}, nativeErr: cause}
	args := createDefaultEeiArgs()
	args.DRWAClassifier = owner
	host, err := NewVMContext(args)
	require.NoError(t, err)
	input := &vmcommon.ContractCallInput{
		VMInput:       vmcommon.VMInput{Arguments: [][]byte{[]byte("CEB"), []byte("CLOSURE_ACK"), []byte("ORD-abcdef")}},
		RecipientAddr: core.ESDTSCAddress, Function: "DRWAAcknowledgePhase",
	}
	_, driven, err := host.driveDRWARegistration(input)
	require.True(t, driven)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), "committed malformed association is not a local store failure")
}

func (d *y05NameOnlyDriver) WithTokenClassification(accounts state.AccountsAdapter, token []byte, run func(bool) (*vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error) {
	d.classified++
	return d.publicClassifier.WithTokenClassification(accounts, token, run)
}
func (*y05NameOnlyDriver) IsDRWARegistrationDriver(name string) bool {
	return name == "DRWAReplicateBootstrapState"
}
func (d *y05NameOnlyDriver) DriveDRWARegistration(_ state.AccountsAdapter, _ *vmcommon.ContractCallInput, available uint64) (*vmcommon.VMOutput, uint64, error) {
	d.driven++
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, available, nil
}

func TestY05SyntheticOrdinaryTokenNameAloneCannotReachDRWADriver(t *testing.T) {
	owner := &y05NameOnlyDriver{publicClassifier: &publicClassifier{}}
	args := createDefaultEeiArgs()
	args.DRWAClassifier = owner
	host, err := NewVMContext(args)
	require.NoError(t, err)
	input := &vmcommon.ContractCallInput{
		VMInput:       vmcommon.VMInput{Arguments: [][]byte{[]byte("ORD-abcdef")}},
		RecipientAddr: core.ESDTSCAddress, Function: "DRWAReplicateBootstrapState",
	}
	_, _, _ = host.driveDRWARegistration(input)
	if owner.classified != 1 {
		t.Errorf("classification must precede the DRWA driver: got %d calls", owner.classified)
	}
	if owner.driven != 0 {
		t.Errorf("ordinary token must stay on upstream unknown-method path: driver called %d times", owner.driven)
	}
}
