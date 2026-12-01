package systemSmartContracts

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Test ordinary token-property retrieval through the public ESDT system contract,
// including the distinction between a missing token and a token with zero supply.
func TestQualF4StdESDTPropertiesReadback(t *testing.T) {
	const tokenID = "SAMPLE-abcdef"
	for _, tc := range []struct {
		name      string
		value     int64
		gas       uint64
		arguments [][]byte
		code      vmcommon.ReturnCode
		message   string
	}{
		{"value-not-zero", 1, 10, [][]byte{[]byte(tokenID)}, vmcommon.UserError, "callValue must be 0"},
		{"missing-argument", 0, 10, nil, vmcommon.UserError, vm.ErrInvalidNumOfArguments.Error()},
		{"insufficient-gas", 0, 0, [][]byte{[]byte(tokenID)}, vmcommon.OutOfGas, vm.ErrNotEnoughGas.Error()},
		{"missing-token", 0, 10, [][]byte{[]byte("MISSING-abcdef")}, vmcommon.UserError, vm.ErrNoTickerWithGivenName.Error()},
		{"existing-token", 0, 10, [][]byte{[]byte(tokenID)}, vmcommon.Ok, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockArgumentsForESDT()
			eei := createDefaultEei()
			args.Eei = eei
			args.GasCost.MetaChainSystemSCsCost.ESDTOperations = 10
			contract, err := NewESDTSmartContract(args)
			require.NoError(t, err)
			owner := []byte("owner")
			record := &ESDTDataV2{
				TokenName: []byte("Sample"), TokenType: []byte(core.FungibleESDT),
				OwnerAddress: owner, MintedValue: big.NewInt(0), BurntValue: big.NewInt(0),
				NumDecimals: 6, Mintable: true,
			}
			raw, err := args.Marshalizer.Marshal(record)
			require.NoError(t, err)
			eei.SetStorage([]byte(tokenID), raw)
			eei.SetGasProvided(tc.gas)
			input := getDefaultVmInputForFunc("getTokenProperties", tc.arguments)
			input.CallValue = big.NewInt(tc.value)
			require.Equal(t, tc.code, contract.Execute(input))
			require.Equal(t, raw, eei.GetStorage([]byte(tokenID)), "read must not change token data")
			if tc.code != vmcommon.Ok {
				require.Contains(t, eei.returnMessage, tc.message)
				require.Empty(t, eei.output)
				return
			}
			require.Equal(t, "", eei.returnMessage)
			require.Equal(t, [][]byte{
				[]byte("Sample"), []byte(core.FungibleESDT), owner,
				[]byte("0"), []byte("0"), []byte("NumDecimals-6"),
				[]byte("IsPaused-false"), []byte("CanUpgrade-false"), []byte("CanMint-true"),
				[]byte("CanBurn-false"), []byte("CanChangeOwner-false"), []byte("CanPause-false"),
				[]byte("CanFreeze-false"), []byte("CanWipe-false"), []byte("CanAddSpecialRoles-false"),
				[]byte("CanTransferNFTCreateRole-false"), []byte("NFTCreateStopped-false"), []byte("NumWiped-0"),
			}, eei.output)
		})
	}
}

// Contract configuration readback must reject invalid view inputs without changing
// the configured base issuance cost or exposing a partial output.
func TestQualF4StdESDTConfigView(t *testing.T) {
	for _, tc := range []struct {
		name      string
		value     int64
		gas       uint64
		arguments [][]byte
		code      vmcommon.ReturnCode
		message   string
	}{
		{"value", 1, 10, nil, vmcommon.UserError, vm.ErrCallValueMustBeZero.Error()},
		{"gas", 0, 0, nil, vmcommon.OutOfGas, vm.ErrNotEnoughGas.Error()},
		{"unneeded-argument", 0, 10, [][]byte{[]byte("extra")}, vmcommon.UserError, vm.ErrInvalidNumOfArguments.Error()},
		{"read", 0, 10, nil, vmcommon.Ok, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockArgumentsForESDT()
			eei := createDefaultEei()
			args.Eei = eei
			args.GasCost.MetaChainSystemSCsCost.ESDTOperations = 10
			contract, err := NewESDTSmartContract(args)
			require.NoError(t, err)
			record := &ESDTConfig{OwnerAddress: []byte("owner"), BaseIssuingCost: big.NewInt(731), MinTokenNameLength: 4, MaxTokenNameLength: 18}
			raw, err := args.Marshalizer.Marshal(record)
			require.NoError(t, err)
			eei.SetStorage([]byte(configKeyPrefix), raw)
			eei.SetGasProvided(tc.gas)
			input := getDefaultVmInputForFunc("getContractConfig", tc.arguments)
			input.CallValue = big.NewInt(tc.value)
			require.Equal(t, tc.code, contract.Execute(input))
			require.Equal(t, raw, eei.GetStorage([]byte(configKeyPrefix)))
			if tc.code != vmcommon.Ok {
				require.Contains(t, eei.returnMessage, tc.message)
				require.Empty(t, eei.output)
				return
			}
			require.Equal(t, "", eei.returnMessage)
			require.Equal(t, [][]byte{[]byte("owner"), big.NewInt(731).Bytes(), {4}, {18}}, eei.output)
		})
	}
}

// Changes to ordinary issuance configuration must either be stored in full or
// rejected with the previous configuration unchanged.
func TestQualF4StdESDTConfigChangeKeepsPreviousSettings(t *testing.T) {
	for _, tc := range []struct {
		name    string
		address []byte
		min     byte
		max     byte
		value   int64
		gas     uint64
		code    vmcommon.ReturnCode
		message string
	}{
		{"nonzero-value", []byte("next"), 5, 20, 1, 10, vmcommon.UserError, "callValue must be 0"},
		{"insufficient-gas", []byte("next"), 5, 20, 0, 0, vmcommon.OutOfGas, vm.ErrNotEnoughGas.Error()},
		{"invalid-owner-length", []byte("shorter-address"), 5, 20, 0, 10, vmcommon.UserError, "invalid arguments"},
		{"inverted-name-limits", []byte("next"), 20, 5, 0, 10, vmcommon.UserError, "invalid min and max token name lengths"},
		{"valid", []byte("next"), 5, 20, 0, 10, vmcommon.Ok, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockArgumentsForESDT()
			eei := createDefaultEei()
			args.Eei = eei
			args.GasCost.MetaChainSystemSCsCost.ESDTOperations = 10
			contract, err := NewESDTSmartContract(args)
			require.NoError(t, err)
			record := &ESDTConfig{OwnerAddress: []byte("init"), BaseIssuingCost: big.NewInt(92), MinTokenNameLength: 4, MaxTokenNameLength: 18}
			raw, err := args.Marshalizer.Marshal(record)
			require.NoError(t, err)
			eei.SetStorage([]byte(configKeyPrefix), raw)
			eei.SetGasProvided(tc.gas)
			input := getDefaultVmInputForFunc("configChange", [][]byte{tc.address, big.NewInt(731).Bytes(), {tc.min}, {tc.max}})
			input.CallerAddr = record.OwnerAddress
			input.CallValue = big.NewInt(tc.value)
			require.Equal(t, tc.code, contract.Execute(input))
			stored := eei.GetStorage([]byte(configKeyPrefix))
			if tc.code != vmcommon.Ok {
				require.Contains(t, eei.returnMessage, tc.message)
				require.Equal(t, raw, stored)
				return
			}
			var updated ESDTConfig
			require.NoError(t, args.Marshalizer.Unmarshal(&updated, stored))
			require.Equal(t, tc.address, updated.OwnerAddress)
			require.Equal(t, big.NewInt(731), updated.BaseIssuingCost)
			require.Equal(t, uint32(tc.min), updated.MinTokenNameLength)
			require.Equal(t, uint32(tc.max), updated.MaxTokenNameLength)
		})
	}
}

// Claiming the collected issuance fees moves exactly the current contract
// balance. Invalid or unaffordable calls leave the fee balance untouched.
func TestQualF4StdESDTClaimBalance(t *testing.T) {
	for _, tc := range []struct {
		name      string
		value     int64
		gas       uint64
		arguments [][]byte
		code      vmcommon.ReturnCode
		message   string
	}{
		{"nonzero-value", 1, 10, nil, vmcommon.UserError, "callValue must be 0"},
		{"insufficient-gas", 0, 0, nil, vmcommon.OutOfGas, vm.ErrNotEnoughGas.Error()},
		{"extra-argument", 0, 10, [][]byte{[]byte("extra")}, vmcommon.UserError, vm.ErrInvalidNumOfArguments.Error()},
		{"claim", 0, 10, nil, vmcommon.Ok, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockArgumentsForESDT()
			eei := createDefaultEei()
			args.Eei = eei
			args.GasCost.MetaChainSystemSCsCost.ESDTOperations = 10
			contract, err := NewESDTSmartContract(args)
			require.NoError(t, err)
			owner := []byte("init")
			record := &ESDTConfig{OwnerAddress: owner, BaseIssuingCost: big.NewInt(92), MinTokenNameLength: 4, MaxTokenNameLength: 18}
			raw, err := args.Marshalizer.Marshal(record)
			require.NoError(t, err)
			eei.SetStorage([]byte(configKeyPrefix), raw)
			eei.SetGasProvided(tc.gas)
			input := getDefaultVmInputForFunc("claim", tc.arguments)
			input.CallerAddr = owner
			input.CallValue = big.NewInt(tc.value)
			const balance = 137
			eei.outputAccounts[string(input.RecipientAddr)] = &vmcommon.OutputAccount{
				Address: input.RecipientAddr, Balance: big.NewInt(balance), BalanceDelta: big.NewInt(0),
			}
			require.Equal(t, tc.code, contract.Execute(input))
			require.Equal(t, raw, eei.GetStorage([]byte(configKeyPrefix)))
			from := eei.outputAccounts[string(input.RecipientAddr)]
			if tc.code != vmcommon.Ok {
				require.Contains(t, eei.returnMessage, tc.message)
				require.Zero(t, from.BalanceDelta.Sign())
				require.NotContains(t, eei.outputAccounts, string(owner))
				return
			}
			require.Equal(t, big.NewInt(-balance), from.BalanceDelta)
			require.Equal(t, big.NewInt(balance), eei.outputAccounts[string(owner)].BalanceDelta)
		})
	}
}

// A storage codec failure is distinguished from a valid but rejected change;
// the previous issuance configuration remains intact in either case.
func TestQualF4StdESDTConfigCodecFailure(t *testing.T) {
	for _, stage := range []string{"read", "write"} {
		t.Run(stage, func(t *testing.T) {
			args := createMockArgumentsForESDT()
			eei := createDefaultEei()
			args.Eei = eei
			baseCodec := &mock.MarshalizerMock{}
			previous := &ESDTConfig{OwnerAddress: []byte("init"), BaseIssuingCost: big.NewInt(92), MinTokenNameLength: 4, MaxTokenNameLength: 18}
			raw, err := baseCodec.Marshal(previous)
			require.NoError(t, err)
			eei.SetStorage([]byte(configKeyPrefix), raw)
			failure := errors.New("ordinary configuration codec unavailable")
			args.Marshalizer = &marshallerMock.MarshalizerStub{
				MarshalCalled: func(obj interface{}) ([]byte, error) {
					if stage == "write" {
						return nil, failure
					}
					return baseCodec.Marshal(obj)
				},
				UnmarshalCalled: func(obj interface{}, buffer []byte) error {
					if stage == "read" {
						return failure
					}
					return baseCodec.Unmarshal(obj, buffer)
				},
			}
			c, err := NewESDTSmartContract(args)
			require.NoError(t, err)
			input := getDefaultVmInputForFunc("configChange", [][]byte{[]byte("next"), {12}, {5}, {20}})
			input.CallerAddr = previous.OwnerAddress
			require.Equal(t, vmcommon.UserError, c.Execute(input))
			require.Contains(t, eei.returnMessage, failure.Error())
			require.Equal(t, raw, eei.GetStorage([]byte(configKeyPrefix)))
		})
	}
}
