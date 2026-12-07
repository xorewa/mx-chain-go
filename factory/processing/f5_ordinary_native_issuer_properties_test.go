package processing

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary token symbols are display tickers, not unique identifiers. The
// usual public issuer can create different ordinary tokens with the same
// symbol, and their persisted names, properties and roles remain independent.
func TestF5OrdinaryNativeIssuerSharedTickerProperties(t *testing.T) {
	native, enabled := qualLanetP43MetaNode(t, false), qualLanetP43MetaNode(t, true)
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
	owner := bytes.Repeat([]byte{1}, 32)
	type issuedRecord struct {
		id     []byte
		record vm.DRWATokenAdminRecord
		query  *vmcommon.VMOutput
		roles  *vmcommon.VMOutput
	}
	cases := []struct {
		name, family, function string
		arguments              []string
		check                  func(*testing.T, vm.DRWATokenAdminRecord)
	}{
		{"OrdinaryPayments", core.FungibleESDT, "issue", []string{"\x01", "\x02", "canMint", "true", "canBurn", "true", "canPause", "true", "canFreeze", "true", "canWipe", "true", "canChangeOwner", "true", "canUpgrade", "false"},
			func(t *testing.T, r vm.DRWATokenAdminRecord) {
				require.True(t, r.Mintable && r.Burnable && r.CanPause && r.CanFreeze && r.CanWipe && r.CanChangeOwner)
				require.False(t, r.Upgradable)
				require.Empty(t, r.Roles)
			}},
		{"OrdinaryCollectible", core.NonFungibleESDTv2, "issueNonFungible", []string{"canTransferNFTCreateRole", "true", "canCreateMultiShard", "true", "canAddSpecialRoles", "true", "canUpgrade", "true"},
			func(t *testing.T, r vm.DRWATokenAdminRecord) {
				require.True(t, r.CanTransferNFTCreateRole && r.CanCreateMultiShard && r.CanAddSpecialRoles && r.Upgradable)
				require.Empty(t, r.Roles)
			}},
		{"OrdinaryDynamic", core.DynamicMetaESDT, "registerAndSetAllRolesDynamic", []string{"META", "\x04", "canAddSpecialRoles", "true", "canUpgrade", "false"},
			func(t *testing.T, r vm.DRWATokenAdminRecord) {
				require.True(t, r.CanAddSpecialRoles)
				require.False(t, r.Upgradable)
				require.Len(t, r.Roles, 1)
				require.Equal(t, owner, r.Roles[0].Address)
				require.NotEmpty(t, r.Roles[0].Roles)
			}},
	}
	stored := make([]issuedRecord, 0, len(cases))
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			build := func() *vmcommon.ContractCallInput {
				args := [][]byte{[]byte(c.name), []byte("ORDSAME")}
				for _, arg := range c.arguments {
					args = append(args, []byte(arg))
				}
				call := qualSP225ESDTCall(c.function, args...)
				call.CallValue = big.NewInt(1000)
				return call
			}
			beforeResults, beforeLogs := len(nativeOut.results), len(nativeOut.logs)
			require.Equal(t, beforeResults, len(enabledOut.results))
			require.Equal(t, beforeLogs, len(enabledOut.logs))
			want, err := nativeTx(qualLanetP43TxOf(build(), uint64(i)))
			require.NoError(t, err)
			got, err := enabledTx(qualLanetP43TxOf(build(), uint64(i)))
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, want)
			require.Equal(t, want, got)
			require.Equal(t, nativeOut.results[beforeResults:], enabledOut.results[beforeResults:])
			require.Equal(t, nativeOut.logs[beforeLogs:], enabledOut.logs[beforeLogs:])
			token := []byte(qualLanetP43TokenFromLogs(nativeOut.logs[beforeLogs:], c.function))
			require.True(t, bytes.HasPrefix(token, []byte("ORDSAME-")))
			for _, prior := range stored {
				require.NotEqual(t, prior.id, token)
			}
			wantRecord, err := nativeReader.TokenAdminRecord(token)
			require.NoError(t, err)
			gotRecord, err := enabledReader.TokenAdminRecord(token)
			require.NoError(t, err)
			require.Equal(t, owner, wantRecord.Owner)
			require.Equal(t, []byte(c.family), wantRecord.TokenType)
			require.Equal(t, wantRecord, gotRecord)
			c.check(t, wantRecord)
			wantFamily, err := nativeReader.TokenFamily(token)
			require.NoError(t, err)
			gotFamily, err := enabledReader.TokenFamily(token)
			require.NoError(t, err)
			require.Equal(t, []byte(c.family), wantFamily)
			require.Equal(t, wantFamily, gotFamily)
			wantBurn, err := nativeReader.HasBurnForAllRole(token)
			require.NoError(t, err)
			gotBurn, err := enabledReader.HasBurnForAllRole(token)
			require.NoError(t, err)
			require.False(t, wantBurn)
			require.Equal(t, wantBurn, gotBurn)

			wantQuery, err := native.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", token))
			require.NoError(t, err)
			gotQuery, err := enabled.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", token))
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, wantQuery.ReturnCode)
			require.NotEmpty(t, wantQuery.ReturnData)
			require.Equal(t, []byte(c.name), wantQuery.ReturnData[0])
			require.Equal(t, wantQuery, gotQuery)
			wantRoles, err := native.system.RunSmartContractCall(qualSP225ESDTCall("getSpecialRoles", token))
			require.NoError(t, err)
			gotRoles, err := enabled.system.RunSmartContractCall(qualSP225ESDTCall("getSpecialRoles", token))
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, wantRoles.ReturnCode)
			require.Len(t, wantRoles.ReturnData, len(wantRecord.Roles))
			require.Equal(t, wantRoles, gotRoles)
			stored = append(stored, issuedRecord{token, wantRecord, wantQuery, wantRoles})
		})
	}
	for _, prior := range stored {
		for _, view := range []struct {
			reader *systemSmartContracts.DRWABurnRoleReader
			node   *qualSP225Node
		}{{nativeReader, native}, {enabledReader, enabled}} {
			record, err := view.reader.TokenAdminRecord(prior.id)
			require.NoError(t, err)
			require.Equal(t, prior.record, record)
			query, err := view.node.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", prior.id))
			require.NoError(t, err)
			require.Equal(t, prior.query, query)
			roles, err := view.node.system.RunSmartContractCall(qualSP225ESDTCall("getSpecialRoles", prior.id))
			require.NoError(t, err)
			require.Equal(t, prior.roles, roles)
		}
	}
	require.Len(t, stored, len(cases))
	wantRoot, err := native.user.Commit()
	require.NoError(t, err)
	gotRoot, err := enabled.user.Commit()
	require.NoError(t, err)
	_, err = enabled.peer.Commit()
	require.NoError(t, err)
	require.NotEqual(t, start, wantRoot)
	require.Equal(t, wantRoot, gotRoot)
	require.NoError(t, enabled.owner.Committed())
}

// Existing public ordinary issuer methods were introduced at distinct native
// epochs. A client asking for a not-yet-available public form sees the same
// upstream result on the two ordinary node configurations.
func TestF5OrdinaryNativeIssuerFeatureAvailability(t *testing.T) {
	nativeFlags, enabledFlags := qualLanetP43Flags(), qualLanetP43Flags()
	nativeFlags.RemoveActiveFlags(common.DynamicESDTFlag, common.MetaESDTSetFlag, common.ESDTRegisterAndSetAllRolesFlag)
	enabledFlags.RemoveActiveFlags(common.DynamicESDTFlag, common.MetaESDTSetFlag, common.ESDTRegisterAndSetAllRolesFlag)
	native := qualLanetP43MetaNodeWith(t, false, qualSP225GenesisStore(t, qualSP225Regulated), nativeFlags)
	enabled := qualLanetP43MetaNodeWith(t, true, qualSP225GenesisStore(t, qualSP225Regulated), enabledFlags)
	require.NoError(t, enabled.owner.BeginExecution())
	root, err := native.user.RootHash()
	require.NoError(t, err)
	enabledRoot, err := enabled.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, enabledRoot)
	nativeJournal, enabledJournal := native.user.JournalLen(), enabled.user.JournalLen()
	cases := []struct {
		method string
		suffix []string
		code   vmcommon.ReturnCode
	}{
		{"registerDynamic", []string{"NFT"}, vmcommon.FunctionNotFound},
		{"registerAndSetAllRolesDynamic", []string{"SFT"}, vmcommon.FunctionNotFound},
		{"registerMetaESDT", []string{"\x02"}, vmcommon.UserError},
		{"registerAndSetAllRoles", []string{"SFT", "\x00"}, vmcommon.FunctionNotFound},
	}
	for _, c := range cases {
		t.Run(c.method, func(t *testing.T) {
			build := func() *vmcommon.ContractCallInput {
				args := [][]byte{[]byte("OrdinaryFeature"), []byte("ORDFEA")}
				for _, arg := range c.suffix {
					args = append(args, []byte(arg))
				}
				call := qualSP225ESDTCall(c.method, args...)
				call.CallValue = big.NewInt(1000)
				return call
			}
			want, err := native.system.RunSmartContractCall(build())
			require.NoError(t, err)
			got, err := enabled.system.RunSmartContractCall(build())
			require.NoError(t, err)
			require.Equal(t, c.code, want.ReturnCode)
			require.Equal(t, "invalid method to call", want.ReturnMessage)
			require.Equal(t, want, got)
			after, err := native.user.RootHash()
			require.NoError(t, err)
			afterEnabled, err := enabled.user.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, enabledRoot, afterEnabled)
			require.Equal(t, nativeJournal, native.user.JournalLen())
			require.Equal(t, enabledJournal, enabled.user.JournalLen())
		})
	}
}

// Ordinary wallet form mistakes and public read-only query availability are
// native regressions. No stored record is edited to manufacture a condition.
func TestF5OrdinaryNativeIssuerPropertyAndQueryValidation(t *testing.T) {
	native, enabled := qualLanetP43MetaNode(t, false), qualLanetP43MetaNode(t, true)
	require.NoError(t, enabled.owner.BeginExecution())
	root, err := native.user.RootHash()
	require.NoError(t, err)
	enabledRoot, err := enabled.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, enabledRoot)
	nativeJournal, enabledJournal := native.user.JournalLen(), enabled.user.JournalLen()

	name, ticker := []byte("OrdinaryToken"), []byte("ORDPROP")
	paid := func(method string, args ...[]byte) *vmcommon.ContractCallInput {
		fresh := make([][]byte, len(args))
		for i, arg := range args {
			fresh[i] = bytes.Clone(arg)
		}
		call := qualSP225ESDTCall(method, fresh...)
		call.CallValue = big.NewInt(1000)
		return call
	}
	cases := []struct {
		name  string
		build func() *vmcommon.ContractCallInput
		code  vmcommon.ReturnCode
	}{
		{"ordinary_name_space", func() *vmcommon.ContractCallInput {
			return paid("issue", []byte("Ordinary Token"), ticker, []byte{1}, []byte{2})
		}, vmcommon.UserError},
		{"ordinary_property_without_value", func() *vmcommon.ContractCallInput {
			return paid("issue", name, ticker, []byte{1}, []byte{2}, []byte("canPause"))
		}, vmcommon.UserError},
		{"ordinary_property_incorrect_boolean", func() *vmcommon.ContractCallInput {
			return paid("issue", name, ticker, []byte{1}, []byte{2}, []byte("canPause"), []byte("yes"))
		}, vmcommon.UserError},
		{"ordinary_dynamic_property_without_value", func() *vmcommon.ContractCallInput {
			return paid("registerAndSetAllRolesDynamic", name, ticker, []byte("META"), []byte{2}, []byte("canUpgrade"))
		}, vmcommon.UserError},
		{"ordinary_role_query_missing_token", func() *vmcommon.ContractCallInput {
			return qualSP225ESDTCall("getSpecialRoles")
		}, vmcommon.UserError},
		{"ordinary_role_query_unknown_token", func() *vmcommon.ContractCallInput {
			return qualSP225ESDTCall("getSpecialRoles", []byte("ORDMISSING-abcdef"))
		}, vmcommon.UserError},
		{"ordinary_role_query_value", func() *vmcommon.ContractCallInput {
			call := qualSP225ESDTCall("getSpecialRoles", []byte("ORDMISSING-abcdef"))
			call.CallValue = big.NewInt(1)
			return call
		}, vmcommon.UserError},
		{"ordinary_role_query_insufficient_gas", func() *vmcommon.ContractCallInput {
			call := qualSP225ESDTCall("getSpecialRoles", []byte("ORDMISSING-abcdef"))
			call.GasProvided = 0
			return call
		}, vmcommon.OutOfGas},
		{"ordinary_property_query_value", func() *vmcommon.ContractCallInput {
			call := qualSP225ESDTCall("getTokenProperties", []byte("ORDMISSING-abcdef"))
			call.CallValue = big.NewInt(1)
			return call
		}, vmcommon.UserError},
		{"ordinary_property_query_insufficient_gas", func() *vmcommon.ContractCallInput {
			call := qualSP225ESDTCall("getTokenProperties", []byte("ORDMISSING-abcdef"))
			call.GasProvided = 0
			return call
		}, vmcommon.OutOfGas},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			want, err := native.system.RunSmartContractCall(c.build())
			require.NoError(t, err)
			got, err := enabled.system.RunSmartContractCall(c.build())
			require.NoError(t, err)
			require.Equal(t, c.code, want.ReturnCode)
			require.Equal(t, want, got)
			after, err := native.user.RootHash()
			require.NoError(t, err)
			afterEnabled, err := enabled.user.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, enabledRoot, afterEnabled)
			require.Equal(t, nativeJournal, native.user.JournalLen())
			require.Equal(t, enabledJournal, enabled.user.JournalLen())
		})
	}
}
