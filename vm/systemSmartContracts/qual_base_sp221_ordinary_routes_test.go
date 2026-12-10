package systemSmartContracts

import (
	"bytes"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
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

// The remaining ordinary DS02 contexts: native family-specific operation
// semantics and epoch flags, not regulated dispatch or L46 accepted receipts.
// The unconfigured observation is also executed on the pinned upstream tree.
func TestQualSP221OrdinaryRouteReadback(t *testing.T) {
	owner := bytes.Repeat([]byte{1}, 32)
	holder := bytes.Repeat([]byte{2}, 32)
	dest := bytes.Repeat([]byte{3}, 32)
	sameShardDest := bytes.Clone(dest)
	sameShardDest[31] = holder[31]
	id := []byte("ORD-abcdef")
	role := []byte(core.ESDTRoleTransfer)
	create := []byte(core.ESDTRoleNFTCreate)
	roles := func(address []byte, r []byte) *ESDTRoles {
		return &ESDTRoles{Address: bytes.Clone(address), Roles: [][]byte{bytes.Clone(r)}}
	}
	type route struct {
		name, function string
		fields         [][]byte
		prepare        func(*ESDTDataV2, *enableEpochsHandlerMock.EnableEpochsHandlerStub)
		code           vmcommon.ReturnCode
		message        string
	}
	for _, family := range []string{core.FungibleESDT, core.NonFungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT, core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT} {
		t.Run(family, func(t *testing.T) {
			entries := []route{
				{"ownership-disabled", "transferOwnership", [][]byte{id, dest}, func(token *ESDTDataV2, _ *enableEpochsHandlerMock.EnableEpochsHandlerStub) {
					token.CanChangeOwner = false
				}, vmcommon.UserError, "cannot change owner of the token"},
				{"upgrade-disabled", "controlChanges", [][]byte{id, []byte(canFreeze), []byte("true")}, func(token *ESDTDataV2, _ *enableEpochsHandlerMock.EnableEpochsHandlerStub) { token.Upgradable = false }, vmcommon.UserError, "token is not upgradable"},
				{"upgrade-multiple-properties", "controlChanges", [][]byte{id, []byte(canFreeze), []byte("true"), []byte(canWipe), []byte("true")}, nil, vmcommon.Ok, ""},
				{"additional-transfer-role", "setSpecialRole", [][]byte{id, dest, role}, func(token *ESDTDataV2, _ *enableEpochsHandlerMock.EnableEpochsHandlerStub) {
					token.SpecialRoles = append(token.SpecialRoles, roles(owner, role))
				}, vmcommon.Ok, ""},
				{"transfer-role-already-present", "setSpecialRole", [][]byte{id, dest, role}, func(token *ESDTDataV2, _ *enableEpochsHandlerMock.EnableEpochsHandlerStub) {
					token.SpecialRoles = append(token.SpecialRoles, roles(dest, role))
				}, vmcommon.UserError, "special role already exists for given address"},
				{"last-transfer-role-removal", "unSetSpecialRole", [][]byte{id, dest, role}, func(token *ESDTDataV2, _ *enableEpochsHandlerMock.EnableEpochsHandlerStub) {
					token.SpecialRoles = append(token.SpecialRoles, roles(dest, role))
				}, vmcommon.Ok, ""},
				{"nonlast-transfer-role-removal", "unSetSpecialRole", [][]byte{id, dest, role}, func(token *ESDTDataV2, _ *enableEpochsHandlerMock.EnableEpochsHandlerStub) {
					token.SpecialRoles = append(token.SpecialRoles, roles(dest, role), roles(owner, role))
				}, vmcommon.Ok, ""},
				{"transfer-role-removal-missing", "unSetSpecialRole", [][]byte{id, dest, role}, nil, vmcommon.UserError, "address does not have special role"},
			}
			if family != core.NonFungibleESDT {
				entries = append(entries, route{"ownership-enabled", "transferOwnership", [][]byte{id, dest}, nil, vmcommon.Ok, ""},
					route{"first-transfer-role", "setSpecialRole", [][]byte{id, dest, role}, nil, vmcommon.Ok, ""})
			}
			if family != core.DynamicNFTESDT && family != core.DynamicSFTESDT && family != core.DynamicMetaESDT {
				entries = append(entries, route{"transfer-role-flag-disabled", "setSpecialRole", [][]byte{id, dest, role}, func(_ *ESDTDataV2, flags *enableEpochsHandlerMock.EnableEpochsHandlerStub) {
					flags.RemoveActiveFlags(common.ESDTTransferRoleFlag)
				}, vmcommon.UserError, vm.ErrInvalidArgument.Error()})
			}
			if family == core.FungibleESDT {
				entries = append(entries, route{"fungible-create-role-transfer", "transferNFTCreateRole", [][]byte{id, holder, dest}, nil, vmcommon.UserError, "invalid function call for fungible tokens"}, route{"fungible-stop-create", "stopNFTCreate", [][]byte{id}, nil, vmcommon.UserError, "invalid function call for fungible tokens"})
			} else {
				entries = append(entries,
					route{"multishard-create-role-transfer", "transferNFTCreateRole", [][]byte{id, holder, sameShardDest}, func(token *ESDTDataV2, _ *enableEpochsHandlerMock.EnableEpochsHandlerStub) {
						token.CanCreateMultiShard = true
					}, vmcommon.Ok, ""},
					route{"create-role-transfer-disabled", "transferNFTCreateRole", [][]byte{id, holder, dest}, func(token *ESDTDataV2, _ *enableEpochsHandlerMock.EnableEpochsHandlerStub) {
						token.CanTransferNFTCreateRole = false
					}, vmcommon.UserError, "NFT create role transfer is not allowed"},
					route{"creation-already-stopped", "stopNFTCreate", [][]byte{id}, func(token *ESDTDataV2, _ *enableEpochsHandlerMock.EnableEpochsHandlerStub) {
						token.NFTCreateStopped = true
						token.SpecialRoles = nil
					}, vmcommon.UserError, "NFT create was already stopped"},
				)
				if family != core.NonFungibleESDT {
					entries = append(entries, route{"stop-create", "stopNFTCreate", [][]byte{id}, nil, vmcommon.Ok, ""})
				}
			}
			for _, tc := range entries {
				t.Run(tc.name, func(t *testing.T) {
					run := func(configured bool) (*vmcommon.VMOutput, []byte) {
						args := createMockArgumentsForESDT()
						args.ESDTSCAddress = core.ESDTSCAddress
						token := &ESDTDataV2{OwnerAddress: bytes.Clone(owner), TokenType: []byte(family), MintedValue: big.NewInt(1), BurntValue: big.NewInt(0), CanChangeOwner: true, Upgradable: true, CanAddSpecialRoles: true, CanTransferNFTCreateRole: true}
						if family != core.FungibleESDT {
							token.SpecialRoles = []*ESDTRoles{roles(holder, create)}
						}
						flags := args.EnableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
						flags.AddActiveFlags(common.DynamicESDTFlag, common.ManagedCryptoAPIsFlag, common.NFTStopCreateFlag)
						if tc.prepare != nil {
							tc.prepare(token, flags)
						}
						before, err := args.Marshalizer.Marshal(token)
						require.NoError(t, err)
						hostArgs := createDefaultEeiArgs()
						hostArgs.BlockChainHook = &mock.BlockChainHookStub{GetStorageDataCalled: func(address, key []byte) ([]byte, uint32, error) {
							if bytes.Equal(address, core.ESDTSCAddress) && bytes.Equal(key, id) {
								return bytes.Clone(before), 0, nil
							}
							return nil, 0, nil
						}, NumberOfShardsCalled: func() uint32 { return 3 }}
						// Candidate-only adapter start.
						classifier := &qualGateG21OrdinaryClassifier{}
						if configured {
							hostArgs.DRWAClassifier = classifier
						}
						// Candidate-only adapter end.
						host, err := NewVMContext(hostArgs)
						require.NoError(t, err)
						host.SetSCAddress(core.ESDTSCAddress)
						args.Eei = host
						contract, err := NewESDTSmartContract(args)
						require.NoError(t, err)
						input := getDefaultVmInputForFunc(tc.function, tc.fields)
						input.CallerAddr, input.RecipientAddr, input.GasProvided = owner, core.ESDTSCAddress, 50000000
						host.SetGasProvided(input.GasProvided)
						execute := func() (*vmcommon.VMOutput, error) {
							code := contract.Execute(input)
							out := host.CreateVMOutput()
							out.ReturnCode = code
							return out, nil
						}
						// Candidate-only execution start.
						out, err := host.ExecuteDRWASystemCall(input, execute)
						if configured {
							require.Positive(t, classifier.calls)
						}
						// Candidate-only execution end.
						require.NoError(t, err)
						require.NotNil(t, out)
						after := bytes.Clone(host.GetStorage(id))
						require.Equal(t, tc.code, out.ReturnCode)
						require.Equal(t, tc.message, out.ReturnMessage)
						if tc.code == vmcommon.Ok {
							require.NotEqual(t, before, after)
						} else {
							require.Equal(t, before, after)
							require.Empty(t, out.Logs)
						}
						return out, after
					}
					plain, state := run(false)
					// Candidate-only comparison start.
					configured, configuredState := run(true)
					require.Equal(t, plain, configured)
					require.Equal(t, state, configuredState)
					// Candidate-only comparison end.
					readback, err := json.Marshal(struct {
						Output *vmcommon.VMOutput
						State  []byte
					}{plain, state})
					require.NoError(t, err)
					t.Logf("ORDINARY-READBACK %s %s", t.Name(), readback)
				})
			}
		})
	}
}
