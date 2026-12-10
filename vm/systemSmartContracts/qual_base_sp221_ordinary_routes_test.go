package systemSmartContracts

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary public ESDT routes only. The configured classifier explicitly
// reports ordinary tokens; no regulated route or admitted operation is tested.
func TestQualBaseSP221OrdinaryPublicRouteEquivalence(t *testing.T) {
	owner := bytes.Repeat([]byte{1}, 32)
	holder := bytes.Repeat([]byte{2}, 32)
	destination := bytes.Repeat([]byte{3}, 32)
	id := []byte("ORD-abcdef")
	for _, tc := range []struct {
		name    string
		args    [][]byte
		bad     [][]byte
		message string
		check   func(*testing.T, *ESDTDataV2)
	}{
		{"transferOwnership", [][]byte{id, destination}, [][]byte{id}, "expected num of arguments 2", func(t *testing.T, token *ESDTDataV2) { require.Equal(t, destination, token.OwnerAddress) }},
		{"controlChanges", [][]byte{id, []byte(canPause), []byte("true")}, [][]byte{id}, "not enough arguments", func(t *testing.T, token *ESDTDataV2) { require.True(t, token.CanPause) }},
		{"transferNFTCreateRole", [][]byte{id, holder, destination}, [][]byte{id, holder}, "not enough arguments", func(t *testing.T, token *ESDTDataV2) {
			require.Len(t, token.SpecialRoles, 2)
			require.Equal(t, holder, token.SpecialRoles[0].Address)
			require.Empty(t, token.SpecialRoles[0].Roles)
			require.Equal(t, destination, token.SpecialRoles[1].Address)
			require.Equal(t, [][]byte{[]byte(core.ESDTRoleNFTCreate)}, token.SpecialRoles[1].Roles)
		}},
		{"stopNFTCreate", [][]byte{id}, [][]byte{id, holder}, "number of arguments must be equal to 1", func(t *testing.T, token *ESDTDataV2) {
			require.True(t, token.NFTCreateStopped)
			require.Len(t, token.SpecialRoles, 1)
			require.Equal(t, holder, token.SpecialRoles[0].Address)
			require.Empty(t, token.SpecialRoles[0].Roles)
		}},
		{"setSpecialRole", [][]byte{id, destination, []byte(core.ESDTRoleTransfer)}, [][]byte{id, destination}, "not enough arguments", func(t *testing.T, token *ESDTDataV2) {
			require.Len(t, token.SpecialRoles, 2)
			require.Equal(t, destination, token.SpecialRoles[1].Address)
			require.Equal(t, [][]byte{[]byte(core.ESDTRoleTransfer)}, token.SpecialRoles[1].Roles)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, refusal := range []bool{false, true} {
				name := "accepted"
				if refusal {
					name = "refused"
				}
				t.Run(name, func(t *testing.T) {
					run := func(configured bool) (*vmcommon.VMOutput, []byte) {
						args := createMockArgumentsForESDT()
						args.ESDTSCAddress = core.ESDTSCAddress
						token := &ESDTDataV2{OwnerAddress: owner, TokenType: []byte(core.NonFungibleESDT), MintedValue: big.NewInt(1), BurntValue: big.NewInt(0),
							CanChangeOwner: true, Upgradable: true, CanAddSpecialRoles: true, CanTransferNFTCreateRole: true,
							SpecialRoles: []*ESDTRoles{{Address: holder, Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate)}}}}
						before, err := args.Marshalizer.Marshal(token)
						require.NoError(t, err)
						hostArgs := createDefaultEeiArgs()
						hostArgs.BlockChainHook = &mock.BlockChainHookStub{
							GetStorageDataCalled: func(address, key []byte) ([]byte, uint32, error) {
								if bytes.Equal(address, core.ESDTSCAddress) && bytes.Equal(key, id) {
									return bytes.Clone(before), 0, nil
								}
								return nil, 0, nil
							},
							NumberOfShardsCalled: func() uint32 { return 3 },
						}
						classifier := &qualGateG21OrdinaryClassifier{}
						if configured {
							hostArgs.DRWAClassifier = classifier
						}
						host, err := NewVMContext(hostArgs)
						require.NoError(t, err)
						host.SetSCAddress(core.ESDTSCAddress)
						args.Eei = host
						contract, err := NewESDTSmartContract(args)
						require.NoError(t, err)
						fields := tc.args
						if refusal {
							fields = tc.bad
						}
						input := getDefaultVmInputForFunc(tc.name, fields)
						input.CallerAddr, input.RecipientAddr, input.GasProvided = owner, core.ESDTSCAddress, 50000000
						host.SetGasProvided(input.GasProvided)
						out, err := host.ExecuteDRWASystemCall(input, func() (*vmcommon.VMOutput, error) {
							code := contract.Execute(input)
							result := host.CreateVMOutput()
							result.ReturnCode = code
							return result, nil
						})
						require.NoError(t, err)
						after := host.GetStorage(id)
						if configured {
							require.Positive(t, classifier.calls)
						}
						if refusal {
							require.Equal(t, vmcommon.FunctionWrongSignature, out.ReturnCode)
							require.Equal(t, tc.message, out.ReturnMessage)
							require.Equal(t, before, after)
							require.Empty(t, out.Logs)
						} else {
							require.Equal(t, vmcommon.Ok, out.ReturnCode)
							require.NotEqual(t, before, after)
							observed := &ESDTDataV2{}
							require.NoError(t, args.Marshalizer.Unmarshal(observed, after))
							tc.check(t, observed)
						}
						return out, bytes.Clone(after)
					}
					plainOut, plainState := run(false)
					configuredOut, configuredState := run(true)
					require.Equal(t, plainOut, configuredOut)
					require.Equal(t, plainState, configuredState)
				})
			}
		})
	}
}
