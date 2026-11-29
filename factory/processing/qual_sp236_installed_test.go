package processing

import (
	"bytes"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// SP2-36 on installed nodes. Metachain: the real ESDT system contract through
// the system VM the production factory builds. Shard: the hook the production
// shard VM factory builds, with the real pinned built-ins. For a regulated
// token the public creator transfer and stop are denied before any effect;
// for an ordinary NFT, SFT and Meta token they give the output, error, gas and
// committed state of a node without DRWA (INV-0). Inert fixtures.

var qualSP236Types = map[string]string{"NFT": core.NonFungibleESDTv2, "SFT": core.SemiFungibleESDT, "META": core.MetaESDT}

// qualSP236MetaStore is a metachain store whose ESDT system contract holds,
// for each family, one regulated and one ordinary token owned by the caller
// of the tests, with the creator holding the create role.
func qualSP236MetaStore(t *testing.T) *state.AccountsDB {
	t.Helper()
	var regulated []string
	for family := range qualSP236Types {
		regulated = append(regulated, qualSP235Token(true, family))
	}
	// One order on every node: the genesis registry numbers its members in
	// the order given, and two nodes are compared by their roots.
	sort.Strings(regulated)
	store := qualSP225GenesisStore(t, regulated...)
	account, err := store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	contract := account.(state.UserAccountHandler)
	owner, creator := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	for family, tokenType := range qualSP236Types {
		for _, isRegulated := range []bool{true, false} {
			token := qualSP235Token(isRegulated, family)
			record, marshalErr := (&marshal.GogoProtoMarshalizer{}).Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: owner,
				TokenName: []byte("Token" + family), TickerName: []byte(token[:len(token)-7]), TokenType: []byte(tokenType),
				CanAddSpecialRoles: true, CanTransferNFTCreateRole: true,
				SpecialRoles: []*systemSmartContracts.ESDTRoles{{Address: creator, Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate), []byte(core.ESDTRoleNFTBurn)}}}})
			require.NoError(t, marshalErr)
			require.NoError(t, contract.SaveKeyValue([]byte(token), record))
		}
	}
	require.NoError(t, store.SaveAccount(contract))
	_, err = store.Commit()
	require.NoError(t, err)
	return store
}

func TestQualSP236InstalledMetaPublicCreatorTransferAndStop(t *testing.T) {
	enabled, native := qualSP225MetaNode(t, true, qualSP236MetaStore(t)), qualSP225MetaNode(t, false, qualSP236MetaStore(t))
	require.NoError(t, enabled.owner.BeginExecution())
	creator, successor, third := bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	for family := range qualSP236Types {
		regulated, ordinary := qualSP235Token(true, family), qualSP235Token(false, family)
		// Regulated: denied on the public path, whoever calls and whatever the
		// record's properties are.
		for name, call := range map[string]*vmcommon.ContractCallInput{
			"transferNFTCreateRole": qualSP225ESDTCall("transferNFTCreateRole", []byte(regulated), creator, successor),
			"stopNFTCreate":         qualSP225ESDTCall("stopNFTCreate", []byte(regulated)),
		} {
			output, err := enabled.system.RunSmartContractCall(call)
			require.NoError(t, err, family+": "+name)
			require.Equal(t, vmcommon.UserError, output.ReturnCode, family+": "+name)
			require.Equal(t, qualSP225Denied, output.ReturnMessage, family+": "+name)
			enabled.requireUntouched(t)
		}
		// Ordinary: the same calls, in the same order, on both nodes.
		calls := func() []*vmcommon.ContractCallInput {
			return []*vmcommon.ContractCallInput{
				qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), third, successor),   // not the holder
				qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), creator, successor), // the transfer
				qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), creator, third),     // the old creator again
				qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), successor, creator), // back
				qualSP225ESDTCall("stopNFTCreate", []byte(ordinary)),                             // the stop
				qualSP225ESDTCall("stopNFTCreate", []byte(ordinary)),                             // already stopped
				qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), creator, successor), // after the stop
				qualSP225ESDTCall("setSpecialRole", []byte(ordinary), successor, []byte(core.ESDTRoleNFTCreate)),
			}
		}
		expected, actual := calls(), calls()
		succeeded := 0
		for i := range expected {
			want, nativeErr := native.system.RunSmartContractCall(expected[i])
			got, enabledErr := enabled.system.RunSmartContractCall(actual[i])
			require.Equal(t, nativeErr, enabledErr, "%s call %d", family, i)
			require.Equal(t, want, got, "%s call %d %s", family, i, expected[i].Function)
			if want != nil && want.ReturnCode == vmcommon.Ok {
				succeeded++
			}
		}
		require.GreaterOrEqual(t, succeeded, 3, "%s: the transfer, the transfer back and the stop really happened", family)
		require.Less(t, succeeded, len(expected), "%s: native refusals are compared too", family)
	}

	// DEFECTS item 29 (measured by Lane T, d5d397751d): the calls above are
	// raw system-VM calls whose output no one applies, so every call of a
	// sequence ran on the state before the sequence and no state was
	// compared. The comparison of the VM outputs above stands; below the
	// same sequences run as transactions through each node's own metachain
	// transaction processor (the runner of Lane T's P43 differential), each
	// on the state the one before left: per transaction the return code, the
	// error, every result and every log are compared, and at the end the
	// committed roots are equal and each differs from the node's start.
	enabled, native = qualLanetP43MetaNodeOver(t, true, qualSP236MetaStore(t)), qualLanetP43MetaNodeOver(t, false, qualSP236MetaStore(t))
	require.NoError(t, enabled.owner.BeginExecution())
	nativeStart, err := native.user.RootHash()
	require.NoError(t, err)
	enabledStart, err := enabled.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, nativeStart, enabledStart)
	nativeTx, nativeOut := qualLanetP43MetaTxs(t, native)
	enabledTx, enabledOut := qualLanetP43MetaTxs(t, enabled)
	nonce := uint64(0)
	families := make([]string, 0, len(qualSP236Types))
	for family := range qualSP236Types {
		families = append(families, family)
	}
	sort.Strings(families)
	for _, family := range families {
		regulated, ordinary := qualSP235Token(true, family), qualSP235Token(false, family)
		// Regulated, on the enforced node: a failed transaction that changes
		// nothing of the node's state but what a failed transaction leaves.
		for name, call := range map[string]*vmcommon.ContractCallInput{
			"transferNFTCreateRole": qualSP225ESDTCall("transferNFTCreateRole", []byte(regulated), creator, successor),
			"stopNFTCreate":         qualSP225ESDTCall("stopNFTCreate", []byte(regulated)),
		} {
			before := len(enabledOut.results)
			code, txErr := enabledTx(qualLanetP43TxOf(call, nonce))
			require.NoError(t, txErr, family+": "+name)
			require.Equal(t, vmcommon.UserError, code, family+": "+name)
			for _, result := range enabledOut.results[before:] {
				require.NotContains(t, string(result.GetData()), "ESDTNFTCreateRoleTransfer", family+": "+name)
			}
			record, readErr := enabled.user.LoadAccount(core.ESDTSCAddress)
			require.NoError(t, readErr)
			stored, _, readErr := record.(state.UserAccountHandler).RetrieveValue([]byte(regulated))
			require.NoError(t, readErr)
			token := &systemSmartContracts.ESDTDataV2{}
			require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(token, stored))
			require.False(t, token.NFTCreateStopped, family+": "+name)
			require.Len(t, token.SpecialRoles, 1, family+": "+name)
			require.Equal(t, creator, token.SpecialRoles[0].Address, family+": "+name)
		}
		// The regulated transactions ran on the enforced node only: drop
		// what they emitted there before the two nodes are compared.
		enabledOut.results, enabledOut.logs = enabledOut.results[:len(nativeOut.results)], enabledOut.logs[:len(nativeOut.logs)]
		sequence := []*vmcommon.ContractCallInput{
			qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), third, successor),   // not the holder
			qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), creator, successor), // the transfer
			qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), creator, third),     // the old creator again
			qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), successor, creator), // back
			qualSP225ESDTCall("stopNFTCreate", []byte(ordinary)),                             // the stop
			qualSP225ESDTCall("stopNFTCreate", []byte(ordinary)),                             // already stopped
			qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), creator, successor), // after the stop
			qualSP225ESDTCall("setSpecialRole", []byte(ordinary), successor, []byte(core.ESDTRoleNFTCreate)),
		}
		codes := make([]vmcommon.ReturnCode, 0, len(sequence))
		for i, call := range sequence {
			resultsFrom, logsFrom := len(nativeOut.results), len(nativeOut.logs)
			require.Equal(t, resultsFrom, len(enabledOut.results), "%s call %d", family, i)
			wantCode, nativeErr := nativeTx(qualLanetP43TxOf(call, nonce))
			gotCode, enabledErr := enabledTx(qualLanetP43TxOf(call, nonce))
			nonce++
			require.Equal(t, nativeErr, enabledErr, "%s call %d", family, i)
			require.Equal(t, wantCode, gotCode, "%s call %d %s", family, i, call.Function)
			require.Equal(t, nativeOut.results[resultsFrom:], enabledOut.results[resultsFrom:], "%s call %d", family, i)
			require.Equal(t, nativeOut.logs[logsFrom:], enabledOut.logs[logsFrom:], "%s call %d", family, i)
			codes = append(codes, wantCode)
		}
		t.Logf("%s: return codes of the ordinary sequence as transactions: %v", family, codes)
		// Each call runs on the state the one before left: the transfer is
		// accepted, after it the old creator is no longer the holder, and
		// the new holder transfers back.
		require.Equal(t, vmcommon.UserError, codes[0], "%s: not the holder", family)
		require.Equal(t, vmcommon.Ok, codes[1], "%s: the transfer", family)
		require.Equal(t, vmcommon.UserError, codes[2], "%s: the old creator after the transfer", family)
		require.Equal(t, vmcommon.Ok, codes[3], "%s: the transfer back", family)
		require.Equal(t, vmcommon.Ok, codes[4], "%s: the stop", family)
	}
	nativeRoot, err := native.user.Commit()
	require.NoError(t, err)
	enabledRoot, err := enabled.user.Commit()
	require.NoError(t, err)
	_, err = enabled.peer.Commit()
	require.NoError(t, err)
	require.Equal(t, nativeRoot, enabledRoot, "identical ordinary state delta on the two nodes")
	require.NotEqual(t, nativeStart, nativeRoot, "the transactions changed the node's state")
	require.NotEqual(t, enabledStart, enabledRoot, "the transactions changed the enforced node's state")
	require.NoError(t, enabled.owner.Committed())
}

// The shard built-in of the creator transfer on the public dispatch. One limit
// of this harness: its coordinator places every address on one shard, so the
// hook loads the metachain system contract as a local sender, which the
// native built-in refuses. The ordinary calls are therefore compared in their
// native refusal and in the creation that follows, not in a completed
// transfer; the completed native transfer on real VMs is
// integrationTests/vm/txsFee/qual_drwa_creator_handover_numbering_test.go.
func TestQualSP236InstalledShardCreatorTransfer(t *testing.T) {
	enabled, native := qualSP235ShardNode(t, true), qualSP235ShardNode(t, false)
	transfer := func(n *qualSP235Shard, token string) *vmcommon.ContractCallInput {
		input := n.call(core.BuiltInFunctionESDTNFTCreateRoleTransfer, n.sender, []byte(token), n.another)
		input.CallerAddr = bytes.Clone(core.ESDTSCAddress)
		return input
	}
	for family := range qualSP235Families {
		regulated, ordinary := qualSP235Token(true, family), qualSP235Token(false, family)
		// Regulated: denied on the public dispatch even with the metachain
		// system contract as its sender; only the protected leg runs it.
		journal := enabled.store.JournalLen()
		output, err := enabled.hook.ProcessBuiltInFunction(transfer(enabled, regulated))
		require.ErrorIs(t, err, drwa.ErrRegulatedTokenOperation, family)
		require.Nil(t, output)
		require.Equal(t, journal, enabled.store.JournalLen(), "the denial wrote nothing")

		// Ordinary: the same calls on both nodes.
		for i, build := range []func(n *qualSP235Shard) *vmcommon.ContractCallInput{
			func(n *qualSP235Shard) *vmcommon.ContractCallInput { return transfer(n, ordinary) },
			func(n *qualSP235Shard) *vmcommon.ContractCallInput { return n.create(ordinary, 1) },
			func(n *qualSP235Shard) *vmcommon.ContractCallInput { return transfer(n, ordinary) },
		} {
			want, nativeErr := native.hook.ProcessBuiltInFunction(build(native))
			got, enabledErr := enabled.hook.ProcessBuiltInFunction(build(enabled))
			require.Equal(t, nativeErr, enabledErr, "%s call %d", family, i)
			require.Equal(t, want, got, "%s call %d", family, i)
		}
	}
	nativeRoot, err := native.store.Commit()
	require.NoError(t, err)
	enabledRoot, err := enabled.store.Commit()
	require.NoError(t, err)
	require.Equal(t, nativeRoot, enabledRoot)
}

// DEFECTS item 29, for the denials: the installed-node tests assert after a
// denied raw system-VM call that the node's journal is empty. That shows DRWA
// itself wrote nothing; it cannot show that the NATIVE write the call would
// have made is absent, because a raw call's output is never applied to the
// accounts. Here the same call is a transaction through each node's own
// metachain transaction processor: on the node without DRWA the stop of a
// token's creation is accepted and the committed root moves; on the enforced
// node, where that token is regulated, the transaction fails, the committed
// root is the root the node started from and the record is byte for byte
// the record of the genesis store.
func TestQualSP236DeniedRegulatedTransactionLeavesWhatTheNativeNodeChanges(t *testing.T) {
	families := make([]string, 0, len(qualSP236Types))
	for family := range qualSP236Types {
		families = append(families, family)
	}
	sort.Strings(families)
	record := func(node *qualSP225Node, token string) []byte {
		account, err := node.user.LoadAccount(core.ESDTSCAddress)
		require.NoError(t, err)
		stored, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(token))
		require.NoError(t, err)
		return bytes.Clone(stored)
	}
	for _, family := range families {
		for _, function := range []string{"stopNFTCreate", "transferNFTCreateRole"} {
			label := family + "/" + function
			regulated := qualSP235Token(true, family)
			enabled, native := qualLanetP43MetaNodeOver(t, true, qualSP236MetaStore(t)), qualLanetP43MetaNodeOver(t, false, qualSP236MetaStore(t))
			require.NoError(t, enabled.owner.BeginExecution())
			nativeStart, err := native.user.RootHash()
			require.NoError(t, err)
			enabledStart, err := enabled.user.RootHash()
			require.NoError(t, err)
			require.Equal(t, nativeStart, enabledStart, label)
			before := record(enabled, regulated)
			require.NotEmpty(t, before, label)
			require.Equal(t, before, record(native, regulated), label)

			call := func() *vmcommon.ContractCallInput {
				if function == "stopNFTCreate" {
					return qualSP225ESDTCall(function, []byte(regulated))
				}
				return qualSP225ESDTCall(function, []byte(regulated), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32))
			}
			nativeTx, _ := qualLanetP43MetaTxs(t, native)
			enabledTx, enabledOut := qualLanetP43MetaTxs(t, enabled)
			nativeCode, nativeErr := nativeTx(qualLanetP43TxOf(call(), 0))
			require.NoError(t, nativeErr, label)
			require.Equal(t, vmcommon.Ok, nativeCode, "%s: accepted where the token is not regulated", label)
			enabledCode, enabledErr := enabledTx(qualLanetP43TxOf(call(), 0))
			require.NoError(t, enabledErr, label)
			require.Equal(t, vmcommon.UserError, enabledCode, "%s: denied on the enforced node", label)
			for _, result := range enabledOut.results {
				require.NotContains(t, string(result.GetData()), "ESDTNFTCreateRoleTransfer", label)
			}

			nativeRoot, err := native.user.Commit()
			require.NoError(t, err)
			enabledRoot, err := enabled.user.Commit()
			require.NoError(t, err)
			_, err = enabled.peer.Commit()
			require.NoError(t, err)
			require.NotEqual(t, nativeStart, nativeRoot, "%s: the native write happened on the node without DRWA", label)
			require.NotEqual(t, before, record(native, regulated), label)
			require.Equal(t, enabledStart, enabledRoot, "%s: nothing of it on the enforced node", label)
			require.Equal(t, before, record(enabled, regulated), label)
			require.NoError(t, enabled.owner.Committed())
		}
	}
}
