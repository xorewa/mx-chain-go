package processing

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Additional ordinary public successful entry forms and legacy ordinary NFT
// support retain complete output/state equivalence. No DRWA registration
// or protected call is made.
func TestF5OrdinaryNativeIssuerAdditionalForms(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		label := "current"
		if legacy {
			label = "legacy_ordinary_nft"
		}
		t.Run(label, func(t *testing.T) {
			nativeFlags, enabledFlags := qualLanetP43Flags(), qualLanetP43Flags()
			// Native NFT update-attributes and add-URI roles require this ordinary epoch flag.
			nativeFlags.AddActiveFlags(common.ESDTTransferRoleFlag)
			enabledFlags.AddActiveFlags(common.ESDTTransferRoleFlag)
			if legacy {
				nativeFlags.RemoveActiveFlags(common.DynamicESDTFlag)
				enabledFlags.RemoveActiveFlags(common.DynamicESDTFlag)
			}
			native := qualLanetP43MetaNodeWith(t, false, qualSP225GenesisStore(t, qualSP225Regulated), nativeFlags)
			enabled := qualLanetP43MetaNodeWith(t, true, qualSP225GenesisStore(t, qualSP225Regulated), enabledFlags)
			require.NoError(t, enabled.owner.BeginExecution())
			start, err := native.user.RootHash()
			require.NoError(t, err)
			gotStart, err := enabled.user.RootHash()
			require.NoError(t, err)
			require.Equal(t, start, gotStart)
			nativeTx, nativeOut := qualLanetP43MetaTxs(t, native)
			enabledTx, enabledOut := qualLanetP43MetaTxs(t, enabled)
			nativeReader, err := systemSmartContracts.NewDRWABurnRoleReader(native.user, native.pcf.coreData.InternalMarshalizer())
			require.NoError(t, err)
			enabledReader, err := systemSmartContracts.NewDRWABurnRoleReader(enabled.user, enabled.pcf.coreData.InternalMarshalizer())
			require.NoError(t, err)
			type ordinaryForm struct {
				name, function, family string
				args                   [][]byte
				hasRoles               bool
			}
			forms := []ordinaryForm{
				{"all_fungible", "registerAndSetAllRoles", core.FungibleESDT, [][]byte{[]byte("OrdAllFungible"), []byte("ORDALF"), []byte("FNG"), []byte{2}}, true},
				{"all_nft", "registerAndSetAllRoles", core.NonFungibleESDTv2, [][]byte{[]byte("OrdAllNFT"), []byte("ORDALN"), []byte("NFT"), []byte{0}}, true},
				{"all_meta", "registerAndSetAllRoles", core.MetaESDT, [][]byte{[]byte("OrdAllMeta"), []byte("ORDALM"), []byte("META"), []byte{4}}, true},
				{"zero_fungible", "issue", core.FungibleESDT, [][]byte{[]byte("OrdZero"), []byte("ORDZERO"), []byte{0}, []byte{2}}, false},
			}
			if legacy {
				forms = []ordinaryForm{
					{"legacy_nft", "issueNonFungible", core.NonFungibleESDT, [][]byte{[]byte("OrdLegacyNFT"), []byte("ORDLNFT")}, false},
					{"legacy_all_nft", "registerAndSetAllRoles", core.NonFungibleESDT, [][]byte{[]byte("OrdLegacyAll"), []byte("ORDLALL"), []byte("NFT"), []byte{0}}, true},
				}
			}
			for nonce, form := range forms {
				t.Run(form.name, func(t *testing.T) {
					build := func() *vmcommon.ContractCallInput {
						input := qualSP225ESDTCall(form.function, form.args...)
						input.CallValue = big.NewInt(1000)
						return input
					}
					results, logs := len(nativeOut.results), len(nativeOut.logs)
					require.Equal(t, results, len(enabledOut.results))
					require.Equal(t, logs, len(enabledOut.logs))
					want, err := nativeTx(qualLanetP43TxOf(build(), uint64(nonce)))
					require.NoError(t, err)
					got, err := enabledTx(qualLanetP43TxOf(build(), uint64(nonce)))
					require.NoError(t, err)
					require.Equal(t, vmcommon.Ok, want)
					require.Equal(t, want, got)
					require.Equal(t, nativeOut.results[results:], enabledOut.results[results:])
					require.Equal(t, nativeOut.logs[logs:], enabledOut.logs[logs:])
					token := []byte(qualLanetP43TokenFromLogs(nativeOut.logs[logs:], form.function))
					require.NotEmpty(t, token)
					wantRecord, err := nativeReader.TokenAdminRecord(token)
					require.NoError(t, err)
					gotRecord, err := enabledReader.TokenAdminRecord(token)
					require.NoError(t, err)
					require.Equal(t, bytes.Repeat([]byte{1}, 32), wantRecord.Owner)
					require.Equal(t, []byte(form.family), wantRecord.TokenType)
					require.Equal(t, wantRecord, gotRecord)
					require.Equal(t, form.hasRoles, len(wantRecord.Roles) != 0)
					wantFamily, err := nativeReader.TokenFamily(token)
					require.NoError(t, err)
					gotFamily, err := enabledReader.TokenFamily(token)
					require.NoError(t, err)
					require.Equal(t, []byte(form.family), wantFamily)
					require.Equal(t, wantFamily, gotFamily)
					wantBurnForAll, err := nativeReader.HasBurnForAllRole(token)
					require.NoError(t, err)
					gotBurnForAll, err := enabledReader.HasBurnForAllRole(token)
					require.NoError(t, err)
					require.False(t, wantBurnForAll)
					require.Equal(t, wantBurnForAll, gotBurnForAll)
					wantQuery, err := native.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", token))
					require.NoError(t, err)
					gotQuery, err := enabled.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", token))
					require.NoError(t, err)
					require.Equal(t, vmcommon.Ok, wantQuery.ReturnCode)
					require.Equal(t, wantQuery, gotQuery)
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

// Routine user input validation against the ordinary system VM. These cases
// are ordinary form, name, fee and decimal mistakes, not attempts to invoke
// any regulated operation. Complete native VM outputs and unchanged stores
// are compared on the two ordinary processor configurations.
func TestF5OrdinaryNativeIssuerBenignValidation(t *testing.T) {
	native, enabled := qualLanetP43MetaNode(t, false), qualLanetP43MetaNode(t, true)
	require.NoError(t, enabled.owner.BeginExecution())
	start, err := native.user.RootHash()
	require.NoError(t, err)
	enabledStart, err := enabled.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, start, enabledStart)
	journal, enabledJournal := native.user.JournalLen(), enabled.user.JournalLen()

	name, ticker := []byte("OrdinaryToken"), []byte("ORDIN")
	paid := func(function string, args ...[]byte) *vmcommon.ContractCallInput {
		call := qualSP225ESDTCall(function, args...)
		call.CallValue = big.NewInt(1000)
		return call
	}
	cases := []struct {
		name  string
		input *vmcommon.ContractCallInput
		code  vmcommon.ReturnCode
	}{
		{"issue_missing_decimals", paid("issue", name, ticker, []byte{1}), vmcommon.FunctionWrongSignature},
		{"issue_fee", qualSP225ESDTCall("issue", name, ticker, []byte{1}, []byte{2}), vmcommon.OutOfFunds},
		{"issue_decimals", paid("issue", name, ticker, []byte{1}, []byte{20}), vmcommon.UserError},
		{"issue_ticker", paid("issue", name, []byte("ord"), []byte{1}, []byte{2}), vmcommon.UserError},
		{"nft_missing_ticker", paid("issueNonFungible", name), vmcommon.UserError},
		{"nft_ticker", paid("issueNonFungible", name, []byte("ord")), vmcommon.UserError},
		{"sft_missing_ticker", paid("issueSemiFungible", name), vmcommon.UserError},
		{"sft_ticker", paid("issueSemiFungible", name, []byte("ord")), vmcommon.UserError},
		{"meta_missing_decimals", paid("registerMetaESDT", name, ticker), vmcommon.UserError},
		{"meta_decimals", paid("registerMetaESDT", name, ticker, []byte{20}), vmcommon.UserError},
		{"meta_ticker", paid("registerMetaESDT", name, []byte("ord"), []byte{2}), vmcommon.UserError},
		{"all_roles_missing_decimals", paid("registerAndSetAllRoles", name, ticker, []byte("META")), vmcommon.UserError},
		{"all_roles_unknown_type", paid("registerAndSetAllRoles", name, ticker, []byte("OTHER"), []byte{2}), vmcommon.UserError},
		{"all_roles_decimals", paid("registerAndSetAllRoles", name, ticker, []byte("META"), []byte{20}), vmcommon.UserError},
		{"all_roles_ticker", paid("registerAndSetAllRoles", name, []byte("ord"), []byte("META"), []byte{2}), vmcommon.UserError},
		{"dynamic_missing_type", paid("registerDynamic", name, ticker), vmcommon.UserError},
		{"dynamic_unknown_type", paid("registerDynamic", name, ticker, []byte("OTHER")), vmcommon.UserError},
		{"dynamic_fungible_not_supported", paid("registerDynamic", name, ticker, []byte("FNG")), vmcommon.UserError},
		{"dynamic_meta_missing_decimals", paid("registerDynamic", name, ticker, []byte("META")), vmcommon.UserError},
		{"dynamic_meta_decimals", paid("registerDynamic", name, ticker, []byte("META"), []byte{20}), vmcommon.UserError},
		{"dynamic_ticker", paid("registerDynamic", name, []byte("ord"), []byte("NFT")), vmcommon.UserError},
		{"dynamic_all_roles_missing_type", paid("registerAndSetAllRolesDynamic", name, ticker), vmcommon.UserError},
		{"query_missing_token", qualSP225ESDTCall("getTokenProperties"), vmcommon.UserError},
		{"query_unknown_token", qualSP225ESDTCall("getTokenProperties", []byte("ORDMISSING-abcdef")), vmcommon.UserError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, err := native.system.RunSmartContractCall(f5CloneOrdinaryIssuerInput(tc.input))
			require.NoError(t, err)
			got, err := enabled.system.RunSmartContractCall(f5CloneOrdinaryIssuerInput(tc.input))
			require.NoError(t, err)
			require.Equal(t, tc.code, want.ReturnCode)
			require.Equal(t, want, got)
			afterNative, err := native.user.RootHash()
			require.NoError(t, err)
			afterEnabled, err := enabled.user.RootHash()
			require.NoError(t, err)
			require.Equal(t, start, afterNative)
			require.Equal(t, enabledStart, afterEnabled)
			require.Equal(t, journal, native.user.JournalLen())
			require.Equal(t, enabledJournal, enabled.user.JournalLen())
		})
	}
}

func f5CloneOrdinaryIssuerInput(input *vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
	clone := *input
	clone.CallerAddr = bytes.Clone(input.CallerAddr)
	clone.RecipientAddr = bytes.Clone(input.RecipientAddr)
	clone.CallValue = new(big.Int).Set(input.CallValue)
	clone.Arguments = make([][]byte, len(input.Arguments))
	for i, arg := range input.Arguments {
		clone.Arguments[i] = bytes.Clone(arg)
	}
	return &clone
}

// Ordinary record availability, not a fabricated readiness outcome: native
// ESDT account absent, and existing ordinary account without that token.
func TestF5OrdinaryNativeIssuerReadAvailability(t *testing.T) {
	node := qualLanetP43MetaNode(t, false)
	empty := integrationtests.CreateInMemoryShardAccountsDB()
	_, err := empty.GetExistingAccount(core.ESDTSCAddress)
	require.Error(t, err)
	// Write the existing account through an actual ordinary native public issuer.
	issue := qualSP225ESDTCall("issue", []byte("OrdinaryPresent"), []byte("ORDPR"), []byte{1}, []byte{2})
	issue.CallValue = big.NewInt(1000)
	tx, _ := qualLanetP43MetaTxs(t, node)
	code, err := tx(qualLanetP43TxOf(issue, 0))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	_, err = node.user.Commit()
	require.NoError(t, err)
	_, err = node.user.GetExistingAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	for _, tc := range []struct {
		name   string
		store  state.AccountsAdapter
		reader *systemSmartContracts.DRWABurnRoleReader
	}{
		{"account_absent", empty, mustF5OrdinaryNativeReader(t, empty, node)},
		{"token_absent", node.user, mustF5OrdinaryNativeReader(t, node.user, node)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := tc.store.RootHash()
			require.NoError(t, err)
			journal := tc.store.JournalLen()
			token := []byte("ORDMISSING-abcdef")
			family, err := tc.reader.TokenFamily(token)
			require.ErrorIs(t, err, systemSmartContracts.ErrDRWABurnRoleRead)
			require.Empty(t, family)
			record, err := tc.reader.TokenAdminRecord(token)
			require.ErrorIs(t, err, systemSmartContracts.ErrDRWABurnRoleRead)
			require.Empty(t, record)
			role, err := tc.reader.HasBurnForAllRole(token)
			require.ErrorIs(t, err, systemSmartContracts.ErrDRWABurnRoleRead)
			require.False(t, role)
			after, err := tc.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, tc.store.JournalLen())
		})
	}
}

func mustF5OrdinaryNativeReader(t *testing.T, store state.AccountsAdapter, node *qualSP225Node) *systemSmartContracts.DRWABurnRoleReader {
	t.Helper()
	reader, err := systemSmartContracts.NewDRWABurnRoleReader(store, node.pcf.coreData.InternalMarshalizer())
	require.NoError(t, err)
	return reader
}
