package systemSmartContracts

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state/accounts"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualSP281COrdinaryESDTRoleViewOrderedOutput(t *testing.T) {
	args := createMockArgumentsForESDT()
	want := [][]byte{[]byte("first"), []byte(core.ESDTRoleLocalMint), []byte(core.ESDTRoleLocalBurn), []byte("second"), []byte(core.ESDTRoleLocalBurn)}
	token := &ESDTDataV2{SpecialRoles: []*ESDTRoles{
		{Address: want[0], Roles: want[1:3]}, {Address: want[3], Roles: want[4:]},
	}}
	encoded, err := args.Marshalizer.Marshal(token)
	require.NoError(t, err)
	var got [][]byte
	args.Eei = &mock.SystemEIStub{
		GetStorageCalled: func(key []byte) []byte { return encoded },
		FinishCalled:     func(value []byte) { got = append(got, value) },
	}
	contract, err := NewESDTSmartContract(args)
	require.NoError(t, err)
	in := getDefaultVmInputForFunc("getAllAddressesAndRoles", [][]byte{[]byte("fixture")})
	in.CallValue = big.NewInt(0)
	require.Equal(t, vmcommon.Ok, contract.Execute(in))
	require.Equal(t, want, got)
	in.CallValue = big.NewInt(1)
	got = nil
	require.Equal(t, vmcommon.UserError, contract.Execute(in))
	require.Empty(t, got)
}

func TestQualSP281COrdinaryValidatorStatusReadback(t *testing.T) {
	key := []byte("fixture-validator")
	peer, err := accounts.NewPeerAccount(key)
	require.NoError(t, err)
	peer.List = string(common.WaitingList)
	for _, tc := range []struct {
		name    string
		account vmcommon.AccountHandler
		err     error
		want    string
	}{
		{"missing", nil, errors.New("fixture missing"), string(common.InactiveList)},
		{"ordinary account", &stateMock.AccountWrapMock{}, nil, string(common.InactiveList)},
		{"peer", peer, nil, string(common.WaitingList)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createDefaultEeiArgs()
			args.ValidatorAccountsDB = &stateMock.AccountsStub{GetExistingAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
				require.Equal(t, key, address)
				return tc.account, tc.err
			}}
			context, err := NewVMContext(args)
			require.NoError(t, err)
			require.Equal(t, tc.want, context.StatusFromValidatorStatistics(key))
		})
	}
}

func TestQualSP281COrdinaryESDTConfigViewUnavailableStorage(t *testing.T) {
	args := createMockArgumentsForESDT()
	var output [][]byte
	var message string
	args.Eei = &mock.SystemEIStub{
		GetStorageCalled: func(key []byte) []byte {
			require.Equal(t, []byte(configKeyPrefix), key)
			return []byte("{")
		},
		FinishCalled:           func(value []byte) { output = append(output, value) },
		AddReturnMessageCalled: func(value string) { message = value },
	}
	contract, err := NewESDTSmartContract(args)
	require.NoError(t, err)
	input := getDefaultVmInputForFunc("getContractConfig", nil)
	input.CallValue = big.NewInt(0)
	require.Equal(t, vmcommon.UserError, contract.Execute(input))
	require.NotEmpty(t, message)
	require.Empty(t, output)
}
