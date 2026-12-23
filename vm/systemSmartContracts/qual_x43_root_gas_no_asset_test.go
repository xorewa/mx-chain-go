package systemSmartContracts

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// Gas-unit drivers carry no asset deposit; the host cannot turn their output
// balance deltas into an escrow credit.
type qualX43GasDriver struct{ *qualSP238Driver }

func (*qualX43GasDriver) IsDRWARegistrationDriver(function string) bool {
	return function == "DRWAStartGasFundedRoot"
}

func TestQualX43RootGasDriverNeverMovesAssetBalance(t *testing.T) {
	escrow := bytes.Clone(core.ESDTSCAddress)
	escrow[29] = 0x43
	owner := &qualX43GasDriver{&qualSP238Driver{publicClassifier: &publicClassifier{regulated: true},
		output: &vmcommon.VMOutput{OutputAccounts: map[string]*vmcommon.OutputAccount{
			string(escrow): {Address: bytes.Clone(escrow), BalanceDelta: big.NewInt(20)},
		}}, remaining: 900}}
	_, host := qualSP234Contract(t, owner, core.FungibleESDT)
	host.SetGasProvided(1000)
	host.outputAccounts[string(core.ESDTSCAddress)] = &vmcommon.OutputAccount{
		Address: bytes.Clone(core.ESDTSCAddress), BalanceDelta: big.NewInt(0)}
	input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
		CallType: vmData.DirectCall, CallValue: big.NewInt(0), GasProvided: 1000,
		Arguments: [][]byte{[]byte("TOKEN-abcdef")}},
		RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "DRWAStartGasFundedRoot"}
	got, taken, err := host.driveDRWARegistration(input)
	require.NoError(t, err)
	require.True(t, taken)
	require.Equal(t, 1, owner.publicClassifier.calls, "the regulated token is classified before driver work")
	require.Equal(t, vmcommon.Ok, got.ReturnCode)
	require.Zero(t, host.outputAccounts[string(core.ESDTSCAddress)].BalanceDelta.Sign())
	require.Nil(t, host.outputAccounts[string(escrow)], "a driver result cannot create an asset deposit")
}
