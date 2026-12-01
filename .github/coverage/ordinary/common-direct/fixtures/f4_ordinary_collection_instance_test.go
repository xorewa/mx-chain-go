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

func TestQualF4StdOrdinaryCollectionInstanceReadback(t *testing.T) {
	codec := &mock.MarshalizerMock{}
	token := []byte("COLL-123456")
	owner := mock.NewUserAccount(bytes.Repeat([]byte{9}, 32))
	roles, err := NewESDTRolesFunc(codec, true)
	require.NoError(t, err)
	// The fixture represents an already authorized ordinary collection creator.
	encodedRoles, err := codec.Marshal(&esdt.ESDTRoles{Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate)}})
	require.NoError(t, err)
	roleKey := append(append([]byte(nil), roleKeyPrefix...), token...)
	require.NoError(t, owner.AccountDataHandler().SaveKeyValue(roleKey, encodedRoles))
	require.NoError(t, roles.CheckAllowedToExecute(owner, token, []byte(core.ESDTRoleNFTCreate)))

	store := createNewESDTDataStorageHandler()
	settingsErr := errors.New("collection type read unavailable")
	var typeErr error
	settings := &mock.GlobalSettingsHandlerStub{GetTokenTypeCalled: func(key []byte) (uint32, error) {
		require.Equal(t, append([]byte(baseESDTKeyPrefix), token...), key)
		return uint32(core.NonFungible), typeErr
	}}
	enabled := &mock.EnableEpochsHandlerStub{IsFlagEnabledCalled: func(flag core.EnableEpochFlag) bool {
		return flag == DynamicEsdtFlag || flag == ValueLengthCheckFlag
	}}
	create, err := NewESDTNFTCreateFunc(11, vmcommon.BaseOperationCost{StorePerByte: 2}, codec, settings, roles, store, store.accounts, enabled)
	require.NoError(t, err)
	input := &vmcommon.ContractCallInput{RecipientAddr: owner.AddressBytes(), VMInput: vmcommon.VMInput{
		CallerAddr: owner.AddressBytes(), CallValue: big.NewInt(0), GasProvided: 1000,
		Arguments: [][]byte{token, {1}, []byte("original label"), {100}, bytes.Repeat([]byte{7}, 32), []byte("attributes"), []byte("uri")},
	}}
	// First, an unavailable ordinary token-type lookup must not create an instance.
	typeErr = settingsErr
	out, err := create.ProcessBuiltinFunction(owner, nil, input)
	require.ErrorIs(t, err, settingsErr)
	require.Nil(t, out)
	nonce, err := getLatestNonce(owner, token)
	require.NoError(t, err)
	require.Zero(t, nonce)

	typeErr = nil
	out, err = create.ProcessBuiltinFunction(owner, nil, input)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.Equal(t, [][]byte{{1}}, out.ReturnData)
	var payloadBytes uint64
	for _, arg := range input.Arguments {
		payloadBytes += uint64(len(arg))
	}
	require.Equal(t, input.GasProvided-11-2*payloadBytes, out.GasRemaining)
	instance, nonce := readNFTData(t, owner, codec, token, 1, owner.AddressBytes())
	require.Equal(t, uint64(1), nonce)
	require.Equal(t, uint32(core.NonFungible), instance.Type)
	require.Equal(t, big.NewInt(1), instance.Value)
	key := append(append([]byte(baseESDTKeyPrefix), token...), 1)
	meta, _, err := store.getESDTDigitalTokenDataFromSystemAccount(key, defaultQueryOptions())
	require.NoError(t, err)
	require.Equal(t, []byte("original label"), meta.TokenMetaData.Name)
	require.Equal(t, owner.AddressBytes(), meta.TokenMetaData.Creator)
	require.Equal(t, uint32(100), meta.TokenMetaData.Royalties)
	require.Equal(t, []byte("attributes"), meta.TokenMetaData.Attributes)
	require.Equal(t, [][]byte{[]byte("uri")}, meta.TokenMetaData.URIs)
	require.Len(t, out.Logs, 1)
	require.Equal(t, []byte(core.BuiltInFunctionESDTNFTCreate), out.Logs[0].Identifier)
}

// A normal dynamic collection metadata update writes all supplied labels and
// leaves the token balance and identity unchanged.
func TestQualF4StdOrdinaryDynamicMetadataReadback(t *testing.T) {
	codec := &mock.MarshalizerMock{}
	token := []byte("DYN-123456")
	address := bytes.Repeat([]byte{8}, 32)
	owner := mock.NewUserAccount(address)
	roles, err := NewESDTRolesFunc(codec, true)
	require.NoError(t, err)
	encodedRoles, err := codec.Marshal(&esdt.ESDTRoles{Roles: [][]byte{[]byte(core.ESDTRoleNFTUpdate)}})
	require.NoError(t, err)
	roleKey := append(append([]byte(nil), roleKeyPrefix...), token...)
	require.NoError(t, owner.AccountDataHandler().SaveKeyValue(roleKey, encodedRoles))
	require.NoError(t, roles.CheckAllowedToExecute(owner, token, []byte(core.ESDTRoleNFTUpdate)))

	key := append([]byte(baseESDTKeyPrefix), token...)
	initial := &esdt.ESDigitalToken{Type: uint32(core.DynamicSFT), Value: big.NewInt(9), TokenMetaData: &esdt.MetaData{
		Nonce: 3, Name: []byte("old"), Creator: address, Royalties: 100, Hash: []byte("old hash"), Attributes: []byte("old attributes"), URIs: [][]byte{[]byte("old uri")},
	}}
	stored, err := codec.Marshal(initial)
	require.NoError(t, err)
	storageErr := errors.New("metadata storage unavailable")
	var readErr error
	var writes int
	store := &mock.ESDTNFTStorageHandlerStub{
		GetMetaDataFromSystemAccountCalled: func(k []byte, nonce uint64) (*esdt.ESDigitalToken, error) {
			require.Equal(t, key, k)
			require.Equal(t, uint64(3), nonce)
			if readErr != nil {
				return nil, readErr
			}
			result := &esdt.ESDigitalToken{}
			require.NoError(t, codec.Unmarshal(result, stored))
			return result, nil
		},
		SaveMetaDataToSystemAccountCalled: func(k []byte, nonce uint64, data *esdt.ESDigitalToken) error {
			require.Equal(t, key, k)
			require.Equal(t, uint64(3), nonce)
			writes++
			stored, err = codec.Marshal(data)
			return err
		},
	}
	settings := &mock.GlobalSettingsHandlerStub{GetTokenTypeCalled: func(k []byte) (uint32, error) {
		require.Equal(t, key, k)
		return uint32(core.DynamicSFT), nil
	}}
	flags := &mock.EnableEpochsHandlerStub{IsFlagEnabledCalled: func(flag core.EnableEpochFlag) bool { return flag == DynamicEsdtFlag }}
	update, err := NewESDTMetaDataUpdateFunc(5, vmcommon.BaseOperationCost{}, &mock.AccountsStub{}, settings, store, roles, flags, codec)
	require.NoError(t, err)
	input := &vmcommon.ContractCallInput{RecipientAddr: address, VMInput: vmcommon.VMInput{CallerAddr: address, CallValue: big.NewInt(0), GasProvided: 20,
		Arguments: [][]byte{token, {3}, []byte("new label"), {200}, []byte("new hash"), []byte("new attributes"), []byte("new uri")}}}
	before := append([]byte(nil), stored...)
	readErr = storageErr
	out, err := update.ProcessBuiltinFunction(owner, nil, input)
	require.ErrorIs(t, err, storageErr)
	require.Nil(t, out)
	require.Zero(t, writes)
	require.Equal(t, before, stored)
	readErr = nil
	out, err = update.ProcessBuiltinFunction(owner, nil, input)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.Equal(t, uint64(15), out.GasRemaining)
	require.Equal(t, 1, writes)
	result := &esdt.ESDigitalToken{}
	require.NoError(t, codec.Unmarshal(result, stored))
	require.Equal(t, initial.Value, result.Value)
	require.Equal(t, initial.Type, result.Type)
	require.Equal(t, &esdt.MetaData{Nonce: 3, Name: []byte("new label"), Creator: address, Royalties: 200, Hash: []byte("new hash"), Attributes: []byte("new attributes"), URIs: [][]byte{[]byte("new uri")}}, result.TokenMetaData)
	require.Len(t, out.Logs, 1)
	require.Equal(t, []byte(core.ESDTMetaDataUpdate), out.Logs[0].Identifier)
}
