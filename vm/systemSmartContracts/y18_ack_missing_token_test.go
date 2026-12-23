package systemSmartContracts

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestY18AckFunctionNameWithoutTokenCannotDrive(t *testing.T) {
	owner := &y20OrdinaryPhaseAckDriver{publicClassifier: &publicClassifier{}}
	args := createDefaultEeiArgs()
	args.DRWAClassifier = owner
	host, err := NewVMContext(args)
	require.NoError(t, err)
	input := &vmcommon.ContractCallInput{
		VMInput:       vmcommon.VMInput{Arguments: [][]byte{[]byte("CEB"), []byte("CLOSURE_ACK")}},
		RecipientAddr: core.ESDTSCAddress,
		Function:      "DRWAAcknowledgePhase",
	}
	_, _, _ = host.driveDRWARegistration(input)
	require.Zero(t, owner.driven, "a missing token must not enter the phase driver")
	require.Empty(t, owner.classified, "the token-less call cannot be classified")
}
