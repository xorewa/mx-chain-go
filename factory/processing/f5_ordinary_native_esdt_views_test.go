package processing

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Read the existing, public native ESDT view of ordinary role addresses and
// role values after ordinary issuance. The standard record is the actual
// issuer-written record, not a fabricated authority or protected operation.
func TestF5OrdinaryNativeESDTAddressRoleView(t *testing.T) {
	for _, cleanup := range []bool{false, true} {
		t.Run(fmt.Sprintf("metadata_cleanup_%t", cleanup), func(t *testing.T) {
			nativeFlags, enabledFlags := qualLanetP43Flags(), qualLanetP43Flags()
			if cleanup {
				nativeFlags.AddActiveFlags(common.ESDTMetadataContinuousCleanupFlag)
				enabledFlags.AddActiveFlags(common.ESDTMetadataContinuousCleanupFlag)
			}
			native := qualLanetP43MetaNodeWith(t, false, qualSP225GenesisStore(t, qualSP225Regulated), nativeFlags)
			enabled := qualLanetP43MetaNodeWith(t, true, qualSP225GenesisStore(t, qualSP225Regulated), enabledFlags)
			require.NoError(t, enabled.owner.BeginExecution())
			start, err := native.user.RootHash()
			require.NoError(t, err)
			enabledStart, err := enabled.user.RootHash()
			require.NoError(t, err)
			require.Equal(t, start, enabledStart)
			nativeTx, nativeOut := qualLanetP43MetaTxs(t, native)
			enabledTx, enabledOut := qualLanetP43MetaTxs(t, enabled)
			nativeReader, err := systemSmartContracts.NewDRWABurnRoleReader(native.user, native.pcf.coreData.InternalMarshalizer())
			require.NoError(t, err)
			enabledReader, err := systemSmartContracts.NewDRWABurnRoleReader(enabled.user, enabled.pcf.coreData.InternalMarshalizer())
			require.NoError(t, err)

			forms := []struct {
				name, method, family string
				build                func() *vmcommon.ContractCallInput
				ordinaryRoles        []string
			}{
				{"plain_fungible", "issue", core.FungibleESDT, func() *vmcommon.ContractCallInput {
					return newF5OrdinaryViewIssue("issue", "OrdinaryPlain", "ORDVIEW", []byte{1}, []byte{2})
				}, nil},
				{"fungible_roles", "registerAndSetAllRoles", core.FungibleESDT, func() *vmcommon.ContractCallInput {
					return newF5OrdinaryViewIssue("registerAndSetAllRoles", "OrdinaryRole", "ORDROL", []byte("FNG"), []byte{2})
				}, []string{core.ESDTRoleLocalMint, core.ESDTRoleLocalBurn}},
				{"sft_roles", "registerAndSetAllRoles", core.SemiFungibleESDT, func() *vmcommon.ContractCallInput {
					return newF5OrdinaryViewIssue("registerAndSetAllRoles", "OrdinarySFT", "ORDSFT", []byte("SFT"), []byte{0})
				}, []string{core.ESDTRoleNFTCreate, core.ESDTRoleNFTBurn, core.ESDTRoleNFTAddQuantity}},
			}
			owner := bytes.Repeat([]byte{1}, 32)
			for index, form := range forms {
				t.Run(form.name, func(t *testing.T) {
					results, logs := len(nativeOut.results), len(nativeOut.logs)
					require.Equal(t, results, len(enabledOut.results))
					require.Equal(t, logs, len(enabledOut.logs))
					want, err := nativeTx(qualLanetP43TxOf(form.build(), uint64(index)))
					require.NoError(t, err)
					got, err := enabledTx(qualLanetP43TxOf(form.build(), uint64(index)))
					require.NoError(t, err)
					require.Equal(t, vmcommon.Ok, want)
					require.Equal(t, want, got)
					require.Equal(t, nativeOut.results[results:], enabledOut.results[results:])
					require.Equal(t, nativeOut.logs[logs:], enabledOut.logs[logs:])
					token := []byte(qualLanetP43TokenFromLogs(nativeOut.logs[logs:], form.method))
					require.NotEmpty(t, token)
					wantRecord, err := nativeReader.TokenAdminRecord(token)
					require.NoError(t, err)
					gotRecord, err := enabledReader.TokenAdminRecord(token)
					require.NoError(t, err)
					require.Equal(t, owner, wantRecord.Owner)
					require.Equal(t, []byte(form.family), wantRecord.TokenType)
					require.Equal(t, wantRecord, gotRecord)
					var expected [][]byte
					var ordinaryRoles []string
					for _, holder := range wantRecord.Roles {
						expected = append(expected, holder.Address)
						for _, role := range holder.Roles {
							expected = append(expected, role)
							if string(role) == vmcommon.ESDTRoleBurnForAll {
								continue
							}
							require.Equal(t, owner, holder.Address)
							ordinaryRoles = append(ordinaryRoles, string(role))
						}
					}
					require.Equal(t, form.ordinaryRoles, ordinaryRoles)
					wantCleanup, err := nativeReader.HasBurnForAllRole(token)
					require.NoError(t, err)
					gotCleanup, err := enabledReader.HasBurnForAllRole(token)
					require.NoError(t, err)
					require.Equal(t, cleanup, wantCleanup)
					require.Equal(t, wantCleanup, gotCleanup)

					root, err := native.user.RootHash()
					require.NoError(t, err)
					enabledRoot, err := enabled.user.RootHash()
					require.NoError(t, err)
					require.Equal(t, root, enabledRoot)
					journal, enabledJournal := native.user.JournalLen(), enabled.user.JournalLen()
					wantView, err := native.system.RunSmartContractCall(qualSP225ESDTCall("getAllAddressesAndRoles", bytes.Clone(token)))
					require.NoError(t, err)
					gotView, err := enabled.system.RunSmartContractCall(qualSP225ESDTCall("getAllAddressesAndRoles", bytes.Clone(token)))
					require.NoError(t, err)
					require.Equal(t, vmcommon.Ok, wantView.ReturnCode)
					require.Equal(t, wantView, gotView)
					require.Len(t, wantView.ReturnData, len(expected))
					for i, item := range expected {
						require.True(t, bytes.Equal(item, wantView.ReturnData[i]), "view value %d", i)
					}
					after, err := native.user.RootHash()
					require.NoError(t, err)
					afterEnabled, err := enabled.user.RootHash()
					require.NoError(t, err)
					require.Equal(t, root, after)
					require.Equal(t, enabledRoot, afterEnabled)
					require.Equal(t, journal, native.user.JournalLen())
					require.Equal(t, enabledJournal, enabled.user.JournalLen())
				})
			}
			wantRoot, err := native.user.Commit()
			require.NoError(t, err)
			gotRoot, err := enabled.user.Commit()
			require.NoError(t, err)
			_, err = enabled.peer.Commit()
			require.NoError(t, err)
			require.NotEqual(t, start, wantRoot)
			require.Equal(t, wantRoot, gotRoot)
			require.NoError(t, enabled.owner.Committed())
		})
	}
}

func newF5OrdinaryViewIssue(method, name, ticker string, suffix ...[]byte) *vmcommon.ContractCallInput {
	args := [][]byte{[]byte(name), []byte(ticker)}
	args = append(args, suffix...)
	call := qualSP225ESDTCall(method, args...)
	call.CallValue = big.NewInt(1000)
	return call
}

// Native public configuration and role views are read-only. This uses the
// normal configured fee and name bounds and straightforward client mistakes,
// without changing the system configuration or an administrator.
func TestF5OrdinaryNativeESDTViewAvailability(t *testing.T) {
	native, enabled := qualLanetP43MetaNode(t, false), qualLanetP43MetaNode(t, true)
	require.NoError(t, enabled.owner.BeginExecution())
	root, err := native.user.RootHash()
	require.NoError(t, err)
	enabledRoot, err := enabled.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, enabledRoot)
	journal, enabledJournal := native.user.JournalLen(), enabled.user.JournalLen()

	cases := []struct {
		name  string
		build func() *vmcommon.ContractCallInput
		code  vmcommon.ReturnCode
	}{
		{"configuration", func() *vmcommon.ContractCallInput {
			return qualSP225ESDTCall("getContractConfig")
		}, vmcommon.Ok},
		{"configuration_extra_arg", func() *vmcommon.ContractCallInput {
			return qualSP225ESDTCall("getContractConfig", []byte("unexpected"))
		}, vmcommon.UserError},
		{"configuration_fee", func() *vmcommon.ContractCallInput {
			call := qualSP225ESDTCall("getContractConfig")
			call.CallValue = big.NewInt(1)
			return call
		}, vmcommon.UserError},
		{"configuration_gas", func() *vmcommon.ContractCallInput {
			call := qualSP225ESDTCall("getContractConfig")
			call.GasProvided = 0
			return call
		}, vmcommon.OutOfGas},
		{"roles_missing_token", func() *vmcommon.ContractCallInput {
			return qualSP225ESDTCall("getAllAddressesAndRoles")
		}, vmcommon.UserError},
		{"roles_unknown_token", func() *vmcommon.ContractCallInput {
			return qualSP225ESDTCall("getAllAddressesAndRoles", []byte("ORDMISSING-abcdef"))
		}, vmcommon.UserError},
		{"roles_fee", func() *vmcommon.ContractCallInput {
			call := qualSP225ESDTCall("getAllAddressesAndRoles", []byte("ORDMISSING-abcdef"))
			call.CallValue = big.NewInt(1)
			return call
		}, vmcommon.UserError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, err := native.system.RunSmartContractCall(tc.build())
			require.NoError(t, err)
			got, err := enabled.system.RunSmartContractCall(tc.build())
			require.NoError(t, err)
			require.Equal(t, tc.code, want.ReturnCode)
			require.Equal(t, want, got)
			if tc.code == vmcommon.Ok {
				conf := qualSP225SystemSCConfig().ESDTSystemSCConfig
				require.Equal(t, [][]byte{[]byte(conf.OwnerAddress), big.NewInt(1000).Bytes(), {10}, {20}}, want.ReturnData)
			}
			after, err := native.user.RootHash()
			require.NoError(t, err)
			afterEnabled, err := enabled.user.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, enabledRoot, afterEnabled)
			require.Equal(t, journal, native.user.JournalLen())
			require.Equal(t, enabledJournal, enabled.user.JournalLen())
		})
	}
}
