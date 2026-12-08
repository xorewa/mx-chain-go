package systemSmartContracts

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary token: compare the native System-SC route with the same admitted
// ordinary classification. Compare persisted bytes and the complete VM output
// (including value, gas, logs, storage and outgoing transfer data).
func TestQualRev17OrdinaryUnsetRoleEquivalence(t *testing.T) {
	for _, removeLast := range []bool{false, true} {
		name := "retain-other-role"
		if removeLast {
			name = "remove-address-entry"
		}
		t.Run(name, func(t *testing.T) {
			run := func(configured bool) (*vmcommon.VMOutput, []byte) {
				owner := bytes.Repeat([]byte{1}, 32)
				destination := bytes.Repeat([]byte{2}, 32)
				id := []byte("ORD-abcdef")
				roles := [][]byte{[]byte(core.ESDTRoleLocalMint)}
				if !removeLast {
					roles = append(roles, []byte(core.ESDTRoleLocalBurn))
				}
				token := &ESDTDataV2{
					OwnerAddress: owner, TokenType: []byte(core.FungibleESDT),
					MintedValue: big.NewInt(100), BurntValue: big.NewInt(0),
					CanAddSpecialRoles: true,
					SpecialRoles:       []*ESDTRoles{{Address: destination, Roles: roles}},
				}
				args := createMockArgumentsForESDT()
				args.ESDTSCAddress = core.ESDTSCAddress
				prestate, err := args.Marshalizer.Marshal(token)
				require.NoError(t, err)
				contextArgs := createDefaultEeiArgs()
				contextArgs.BlockChainHook = &mock.BlockChainHookStub{
					GetStorageDataCalled: func(address, key []byte) ([]byte, uint32, error) {
						if bytes.Equal(address, core.ESDTSCAddress) && bytes.Equal(key, id) {
							return bytes.Clone(prestate), 0, nil
						}
						return nil, 0, nil
					},
				}
				if configured {
					contextArgs.DRWAClassifier = &qualGateG21OrdinaryClassifier{}
				}
				host, err := NewVMContext(contextArgs)
				require.NoError(t, err)
				host.SetSCAddress(core.ESDTSCAddress)
				args.Eei = host
				contract, err := NewESDTSmartContract(args)
				require.NoError(t, err)
				input := getDefaultVmInputForFunc("unSetSpecialRole", [][]byte{id, destination, []byte(core.ESDTRoleLocalMint)})
				input.CallerAddr, input.RecipientAddr, input.GasProvided = owner, core.ESDTSCAddress, 50000000
				host.SetGasProvided(input.GasProvided)
				output, err := host.ExecuteDRWASystemCall(input, func() (*vmcommon.VMOutput, error) {
					code := contract.Execute(input)
					result := host.CreateVMOutput()
					result.ReturnCode = code
					return result, nil
				})
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, output.ReturnCode)
				updated := host.GetStorage(id)
				if removeLast {
					token.SpecialRoles = token.SpecialRoles[:0]
				} else {
					token.SpecialRoles[0].Roles = roles[1:]
				}
				want, err := args.Marshalizer.Marshal(token)
				require.NoError(t, err)
				require.Equal(t, want, updated)
				transfers := output.OutputAccounts[string(destination)].OutputTransfers
				require.Len(t, transfers, 1)
				require.Equal(t, []byte(core.BuiltInFunctionUnSetESDTRole+"@"+hex.EncodeToString(id)+"@"+hex.EncodeToString([]byte(core.ESDTRoleLocalMint))), transfers[0].Data)
				return output, updated
			}
			plainOutput, plainState := run(false)
			classifiedOutput, classifiedState := run(true)
			require.Equal(t, plainOutput, classifiedOutput)
			require.Equal(t, plainState, classifiedState)
		})
	}
}
