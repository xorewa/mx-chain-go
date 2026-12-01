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

// An ordinary holder setting their own guardian does not modify their token
// record. The native event and gas result describe the maintenance operation,
// and a temporary storage failure returns the original error without an event.
func TestQualF3StdOrdinaryHolderMaintenance(t *testing.T) {
	owner := bytes.Repeat([]byte{1}, 32)
	guardian := bytes.Repeat([]byte{2}, 32)
	service := []byte("holder-service")
	token := []byte("SAMPLE-abcdef")
	storeErr := errors.New("guardian service storage unavailable")
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"normal maintenance", nil},
		{"storage unavailable", storeErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holder := mock.NewUserAccount(owner)
			codec := &mock.MarshalizerMock{}
			tokenKey := computeESDTNFTTokenKey(append(append([]byte(nil), keyPrefix...), token...), 0)
			initial, err := codec.Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(37)})
			require.NoError(t, err)
			require.NoError(t, holder.AccountDataHandler().SaveKeyValue(tokenKey, initial))
			args := createSetGuardianFuncMockArgs()
			args.EnableEpochsHandler = &mock.EnableEpochsHandlerStub{
				IsFlagEnabledCalled: func(flag core.EnableEpochFlag) bool { return flag == SetGuardianFlag },
			}
			calls := 0
			args.GuardedAccountHandler = &mock.GuardedAccountHandlerStub{
				SetGuardianCalled: func(account vmcommon.UserAccountHandler, addr, previous, uid []byte) error {
					calls++
					require.Same(t, holder, account)
					require.Equal(t, guardian, addr)
					require.Empty(t, previous)
					require.Equal(t, service, uid)
					return tc.err
				},
			}
			fn, err := NewSetGuardianFunc(args)
			require.NoError(t, err)
			input := &vmcommon.ContractCallInput{RecipientAddr: owner, VMInput: vmcommon.VMInput{
				CallerAddr: owner, Arguments: [][]byte{guardian, service}, CallValue: big.NewInt(0), GasProvided: args.FuncGasCost + 17,
			}}
			out, err := fn.ProcessBuiltinFunction(holder, holder, input)
			require.ErrorIs(t, err, tc.err)
			require.Equal(t, 1, calls)
			if tc.err == nil {
				require.Equal(t, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 17, Logs: []*vmcommon.LogEntry{
					{Address: owner, Identifier: []byte(core.BuiltInFunctionSetGuardian), Topics: [][]byte{guardian, service}},
				}}, out)
			} else {
				require.Nil(t, out)
			}
			stored, _, err := holder.AccountDataHandler().RetrieveValue(tokenKey)
			require.NoError(t, err)
			require.Equal(t, initial, stored)
			record := &esdt.ESDigitalToken{}
			require.NoError(t, codec.Unmarshal(record, stored))
			require.Equal(t, big.NewInt(37), record.Value)
			require.Equal(t, uint32(core.Fungible), record.Type)
		})
	}
}

// A normal collection creation has its validated NFT payload sent to the
// storage provider; if that provider is unavailable, no new nonce is issued.
func TestQualF3StdOrdinaryNFTCreationStorageUnavailable(t *testing.T) {
	codec := &mock.MarshalizerMock{}
	token := []byte("FRESH-abcdef")
	owner := mock.NewUserAccount(bytes.Repeat([]byte{7}, 32))
	roleData, err := codec.Marshal(&esdt.ESDTRoles{Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate)}})
	require.NoError(t, err)
	require.NoError(t, owner.AccountDataHandler().SaveKeyValue(append(append([]byte(nil), roleKeyPrefix...), token...), roleData))
	roles, err := NewESDTRolesFunc(codec, true)
	require.NoError(t, err)
	accounts := createNewESDTDataStorageHandler().accounts
	failure := errors.New("ordinary collection storage unavailable")
	calls := 0
	store := &mock.ESDTNFTStorageHandlerStub{SaveESDTNFTTokenCalled: func(addr []byte, acc vmcommon.UserAccountHandler, _ []byte, nonce uint64, item *esdt.ESDigitalToken, _ vmcommon.NftSaveArgs) ([]byte, error) {
		calls++
		require.Equal(t, owner.AddressBytes(), addr)
		require.Same(t, owner, acc)
		require.Equal(t, uint64(1), nonce)
		require.Equal(t, big.NewInt(1), item.Value)
		require.Equal(t, []byte("label"), item.TokenMetaData.Name)
		require.Equal(t, owner.AddressBytes(), item.TokenMetaData.Creator)
		return nil, failure
	}}
	create, err := NewESDTNFTCreateFunc(11, vmcommon.BaseOperationCost{StorePerByte: 2}, codec, &mock.GlobalSettingsHandlerStub{}, roles, store, accounts, &mock.EnableEpochsHandlerStub{})
	require.NoError(t, err)
	input := &vmcommon.ContractCallInput{RecipientAddr: owner.AddressBytes(), VMInput: vmcommon.VMInput{
		CallerAddr: owner.AddressBytes(), CallValue: big.NewInt(0), GasProvided: 1000,
		Arguments: [][]byte{token, {1}, []byte("label"), {100}, bytes.Repeat([]byte{1}, 32), []byte("attrs"), []byte("uri")},
	}}
	out, err := create.ProcessBuiltinFunction(owner, nil, input)
	require.ErrorIs(t, err, failure)
	require.Nil(t, out)
	require.Equal(t, 1, calls)
	nonce, err := getLatestNonce(owner, token)
	require.NoError(t, err)
	require.Zero(t, nonce)
}
