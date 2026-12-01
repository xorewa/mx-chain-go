package builtInFunctions

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/mock"
	"github.com/stretchr/testify/require"
)

// A normal same-shard transfer of two ordinary fungible tokens must
// propagate provider errors and report success only on successful persistence.
func TestQualF3StdOrdinaryMultiTransferPersistence(t *testing.T) {
	providerErr := errors.New("recipient metadata provider unavailable")
	saveErr := errors.New("recipient persistence unavailable")
	for _, tc := range []struct {
		name                string
		payableErr, saveErr error
	}{
		{"success", nil, nil},
		{"payable provider unavailable", providerErr, nil},
		{"recipient persistence unavailable", nil, saveErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			multi := createESDTNFTMultiTransferWithMockArguments(0, 1, &mock.GlobalSettingsHandlerStub{})
			senderAddr, recipientAddr := bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
			senderAddr[31], recipientAddr[31] = 0, 0
			sender, err := multi.accounts.LoadAccount(senderAddr)
			require.NoError(t, err)
			recipient, err := multi.accounts.LoadAccount(recipientAddr)
			require.NoError(t, err)
			a, b := sender.(vmcommon.UserAccountHandler), recipient.(vmcommon.UserAccountHandler)
			token1, token2 := []byte("FIRST-abcdef"), []byte("SECOND-abcdef")
			createESDTNFTToken(token1, core.Fungible, 0, big.NewInt(17), multi.marshaller, a)
			createESDTNFTToken(token2, core.Fungible, 0, big.NewInt(29), multi.marshaller, a)
			createESDTNFTToken(token1, core.Fungible, 0, big.NewInt(1), multi.marshaller, b)
			createESDTNFTToken(token2, core.Fungible, 0, big.NewInt(3), multi.marshaller, b)
			payCalls, saveCalls := 0, 0
			checker, err := NewPayableCheckFunc(&mock.PayableHandlerStub{
				IsPayableCalled: func(addr []byte) (bool, error) {
					payCalls++
					require.Equal(t, recipientAddr, addr)
					return tc.payableErr == nil, tc.payableErr
				},
			}, &mock.EnableEpochsHandlerStub{})
			require.NoError(t, err)
			require.NoError(t, multi.SetPayableChecker(checker))
			multi.accounts = &mock.AccountsStub{
				LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
					require.Equal(t, recipientAddr, addr)
					return b, nil
				},
				SaveAccountCalled: func(acc vmcommon.AccountHandler) error {
					require.Same(t, b, acc)
					saveCalls++
					return tc.saveErr
				},
			}
			input := &vmcommon.ContractCallInput{RecipientAddr: senderAddr, VMInput: vmcommon.VMInput{
				CallerAddr: senderAddr, CallValue: big.NewInt(0), GasProvided: 1000,
				Arguments: [][]byte{recipientAddr, {2}, token1, {}, {5}, token2, {}, {7}},
			}}
			out, err := multi.ProcessBuiltinFunction(a, nil, input)
			require.Equal(t, 1, payCalls)
			if tc.payableErr != nil {
				require.ErrorIs(t, err, tc.payableErr)
				require.Nil(t, out)
				require.Zero(t, saveCalls)
				testNFTTokenShouldExist(t, multi.marshaller, sender, token1, 0, big.NewInt(17))
				testNFTTokenShouldExist(t, multi.marshaller, sender, token2, 0, big.NewInt(29))
				testNFTTokenShouldExist(t, multi.marshaller, recipient, token1, 0, big.NewInt(1))
				testNFTTokenShouldExist(t, multi.marshaller, recipient, token2, 0, big.NewInt(3))
				return
			}
			require.Equal(t, 1, saveCalls)
			if tc.saveErr != nil {
				require.ErrorIs(t, err, tc.saveErr)
				require.Nil(t, out)
				// Transaction-level rollback is not this helper's responsibility.
				return
			}
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, out.ReturnCode)
			require.Len(t, out.Logs, 2)
			testNFTTokenShouldExist(t, multi.marshaller, sender, token1, 0, big.NewInt(12))
			testNFTTokenShouldExist(t, multi.marshaller, sender, token2, 0, big.NewInt(22))
			testNFTTokenShouldExist(t, multi.marshaller, recipient, token1, 0, big.NewInt(6))
			testNFTTokenShouldExist(t, multi.marshaller, recipient, token2, 0, big.NewInt(10))
		})
	}
}

// An already registered ordinary holder may enable account guarding; its
// token balances are unaffected and the active guardian is retained.
func TestQualF3StdOrdinaryHolderEnableGuard(t *testing.T) {
	owner := bytes.Repeat([]byte{5}, 32)
	guardian := bytes.Repeat([]byte{6}, 32)
	token := []byte("SAMPLE-abcdef")
	holder := mock.NewUserAccount(owner)
	codec := &mock.MarshalizerMock{}
	createESDTNFTToken(token, core.Fungible, 0, big.NewInt(23), codec, holder)
	args := createGuardAccountArgs()
	args.EnableEpochsHandler = &mock.EnableEpochsHandlerStub{
		IsFlagEnabledCalled: func(flag core.EnableEpochFlag) bool { return flag == SetGuardianFlag },
	}
	reads, cleans := 0, 0
	args.GuardedAccountHandler = &mock.GuardedAccountHandlerStub{
		GetActiveGuardianCalled: func(acc vmcommon.UserAccountHandler) ([]byte, error) {
			require.Same(t, holder, acc)
			reads++
			return guardian, nil
		},
		CleanOtherThanActiveCalled: func(acc vmcommon.UserAccountHandler) {
			require.Same(t, holder, acc)
			cleans++
			require.True(t, vmcommon.CodeMetadataFromBytes(holder.GetCodeMetadata()).Guarded)
		},
	}
	guard, err := NewGuardAccountFunc(args)
	require.NoError(t, err)
	require.False(t, vmcommon.CodeMetadataFromBytes(holder.GetCodeMetadata()).Guarded)
	input := &vmcommon.ContractCallInput{RecipientAddr: owner, VMInput: vmcommon.VMInput{
		CallerAddr: owner, CallValue: big.NewInt(0), GasProvided: args.FuncGasCost + 23,
	}}
	out, err := guard.ProcessBuiltinFunction(holder, holder, input)
	require.NoError(t, err)
	require.Equal(t, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 23, Logs: []*vmcommon.LogEntry{
		{Address: owner, Identifier: []byte(core.BuiltInFunctionGuardAccount)},
	}}, out)
	require.Equal(t, 1, reads)
	require.Equal(t, 1, cleans)
	require.True(t, vmcommon.CodeMetadataFromBytes(holder.GetCodeMetadata()).Guarded)
	testNFTTokenShouldExist(t, codec, holder, token, 0, big.NewInt(23))
}
