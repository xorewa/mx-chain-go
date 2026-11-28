package processing

import (
	"bytes"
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
