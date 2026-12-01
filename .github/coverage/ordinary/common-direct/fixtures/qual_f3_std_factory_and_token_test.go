package builtInFunctions

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/mock"
	"github.com/stretchr/testify/require"
)

// An ordinary built-in factory must reject a zero transfer-role capacity;
// the valid configuration exposes both ordinary role-management functions.
func TestQualF3StdOrdinaryTransferRoleCapacity(t *testing.T) {
	args := createMockArguments()
	args.MaxNumOfAddressesForTransferRole = 0
	f, err := NewBuiltInFunctionsCreator(args)
	require.NoError(t, err)
	require.ErrorIs(t, f.CreateBuiltInFunctionContainer(), ErrInvalidMaxNumAddresses)
	_, err = f.BuiltInFunctionContainer().Get(vmcommon.BuiltInFunctionESDTTransferRoleAddAddress)
	require.ErrorIs(t, err, ErrInvalidContainerKey)

	args.MaxNumOfAddressesForTransferRole = 1
	f, err = NewBuiltInFunctionsCreator(args)
	require.NoError(t, err)
	require.NoError(t, f.CreateBuiltInFunctionContainer())
	for _, name := range []string{vmcommon.BuiltInFunctionESDTTransferRoleAddAddress, vmcommon.BuiltInFunctionESDTTransferRoleDeleteAddress} {
		fn, err := f.BuiltInFunctionContainer().Get(name)
		require.NoError(t, err)
		require.NotNil(t, fn)
	}
}

// Native NFT creation validates ordinary issuance economics before changing
// the collection nonce. A distinct successful transaction stores the instance.
func TestQualF3StdOrdinaryNFTCreationEconomics(t *testing.T) {
	for _, tc := range []struct {
		name         string
		gas          uint64
		qty, royalty uint64
		want         error
	}{
		{"storage gas", 12, 1, 100, ErrNotEnoughGas},
		{"zero quantity", 1000, 0, 100, ErrInvalidArguments},
		{"royalty outside protocol bounds", 1000, 1, uint64(core.MaxRoyalty) + 1, ErrInvalidArguments},
		{"quantity requires role", 1000, 2, 100, ErrActionNotAllowed},
		{"valid", 1000, 1, 100, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			codec := &mock.MarshalizerMock{}
			token := []byte("FRESH-abcdef")
			owner := mock.NewUserAccount(bytes.Repeat([]byte{7}, 32))
			roleData, err := codec.Marshal(&esdt.ESDTRoles{Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate)}})
			require.NoError(t, err)
			require.NoError(t, owner.AccountDataHandler().SaveKeyValue(append(append([]byte(nil), roleKeyPrefix...), token...), roleData))
			roles, err := NewESDTRolesFunc(codec, true)
			require.NoError(t, err)
			require.NoError(t, roles.CheckAllowedToExecute(owner, token, []byte(core.ESDTRoleNFTCreate)))
			store := createNewESDTDataStorageHandler()
			create, err := NewESDTNFTCreateFunc(11, vmcommon.BaseOperationCost{StorePerByte: 2}, codec, &mock.GlobalSettingsHandlerStub{}, roles, store, store.accounts, &mock.EnableEpochsHandlerStub{})
			require.NoError(t, err)
			input := &vmcommon.ContractCallInput{RecipientAddr: owner.AddressBytes(), VMInput: vmcommon.VMInput{
				CallerAddr: owner.AddressBytes(), CallValue: big.NewInt(0), GasProvided: tc.gas,
				Arguments: [][]byte{token, new(big.Int).SetUint64(tc.qty).Bytes(), []byte("label"), new(big.Int).SetUint64(tc.royalty).Bytes(), bytes.Repeat([]byte{1}, 32), []byte("attrs"), []byte("uri")},
			}}
			out, err := create.ProcessBuiltinFunction(owner, nil, input)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				require.Nil(t, out)
				nonce, err := getLatestNonce(owner, token)
				require.NoError(t, err)
				require.Zero(t, nonce)
				return
			}
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, out.ReturnCode)
			require.Equal(t, [][]byte{{1}}, out.ReturnData)
			data, nonce := readNFTData(t, owner, codec, token, 1, owner.AddressBytes())
			require.Equal(t, uint64(1), nonce)
			require.Equal(t, big.NewInt(1), data.Value)
			require.Len(t, out.Logs, 1)
			require.Equal(t, []byte(core.BuiltInFunctionESDTNFTCreate), out.Logs[0].Identifier)
		})
	}
}

// A temporarily unavailable recipient account must return the real storage
// error without debiting either of the sender's ordinary ESDT holdings.
func TestQualF3StdOrdinaryMultiTransferRecipientUnavailable(t *testing.T) {
	multi := createESDTNFTMultiTransferWithMockArguments(0, 1, &mock.GlobalSettingsHandlerStub{})
	senderAddr := bytes.Repeat([]byte{2}, 32)
	senderAddr[31] = 0
	recipientAddr := bytes.Repeat([]byte{3}, 32)
	recipientAddr[31] = 0
	sender, err := multi.accounts.LoadAccount(senderAddr)
	require.NoError(t, err)
	a := sender.(vmcommon.UserAccountHandler)
	token1, token2 := []byte("FIRST-abcdef"), []byte("SECOND-abcdef")
	createESDTNFTToken(token1, core.Fungible, 0, big.NewInt(17), multi.marshaller, a)
	createESDTNFTToken(token2, core.Fungible, 0, big.NewInt(29), multi.marshaller, a)
	failure := errors.New("recipient storage unavailable")
	calls := 0
	multi.accounts = &mock.AccountsStub{LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
		require.Equal(t, recipientAddr, addr)
		calls++
		return nil, failure
	}}
	input := &vmcommon.ContractCallInput{RecipientAddr: senderAddr, VMInput: vmcommon.VMInput{
		CallerAddr: senderAddr, CallValue: big.NewInt(0), GasProvided: 1000,
		Arguments: [][]byte{recipientAddr, {2}, token1, {}, {5}, token2, {}, {7}},
	}}
	out, err := multi.ProcessBuiltinFunction(a, nil, input)
	require.ErrorIs(t, err, failure)
	require.Nil(t, out)
	require.Equal(t, 1, calls)
	testNFTTokenShouldExist(t, multi.marshaller, sender, token1, 0, big.NewInt(17))
	testNFTTokenShouldExist(t, multi.marshaller, sender, token2, 0, big.NewInt(29))
}
