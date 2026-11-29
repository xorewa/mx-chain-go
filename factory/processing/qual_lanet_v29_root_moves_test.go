package processing

import (
	"bytes"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// DEFECTS 29 (Lane T, test only): does the state root that the four INV-0
// precursors compare actually move between the start and the comparison point?
// Each test below is a copy of the precursor named in its comment, with its body
// unchanged, plus the measurement of the start and end root of each node and a
// pin of whether that root moved. The precursors' own files are not edited.

// lanetV29Root records a node's root before and after; moved is false when the
// compared root equals the root the node started from.
func lanetV29Root(t *testing.T, label string, start, end []byte) bool {
	t.Helper()
	moved := !bytes.Equal(start, end)
	t.Logf("V29 %s: start %x end %x moved %v", label, start, end, moved)
	return moved
}

// lanetV29Moved pins, per node, whether the compared root moved, as measured
// on Lane E's head b16c7e1360 (DEFECTS 29). A false entry pins a vacuous root
// comparison: the precursor's equality holds on two unchanged roots.
var lanetV29Moved = map[string]bool{
	// Vacuous: raw systemVM.RunSmartContractCall returns a VM output that is
	// never applied to the accounts (vm/process/systemVM.go L137-171); the
	// application is scProcessor.processVMOutput / processSCOutputAccounts
	// (process/smartContract/processorV2/processV2.go L2101, L2849).
	"sp225-meta/native": false, "sp225-meta/enabled": false,
	"sp236-meta/native": false, "sp236-meta/enabled": false,
	// Real: the hook's ProcessBuiltInFunction saves the accounts it changes.
	"sp225-shard/transfer/native": true, "sp225-shard/transfer/enabled": true,
	"sp225-shard/multi_transfer/native": true, "sp225-shard/multi_transfer/enabled": true,
	"sp225-shard/local_mint/native": true, "sp225-shard/local_mint/enabled": true,
	"sp225-shard/local_burn/native": true, "sp225-shard/local_burn/enabled": true,
	"sp235-shard/native": true, "sp235-shard/enabled": true,
}

func lanetV29Pin(t *testing.T, label string, start, end []byte) {
	t.Helper()
	moved := lanetV29Root(t, label, start, end)
	if want, pinned := lanetV29Moved[label]; pinned {
		require.Equal(t, want, moved, "%s: whether the compared root moved", label)
	}
}

// Copy of TestQualSP225InstalledMetaOrdinaryEquivalence
// (qual_sp225_installed_meta_test.go L259).
func TestQualLanetV29SP225InstalledMetaOrdinaryEquivalenceRootMoves(t *testing.T) {
	enabled := qualSP225MetaNode(t, true, qualSP225GenesisStore(t, qualSP225Regulated))
	native := qualSP225MetaNode(t, false, qualSP225GenesisStore(t, qualSP225Regulated))
	require.Nil(t, native.owner)
	require.False(t, native.system.(vm.DRWANativeCallExecutor).DRWANativeCallConfigured(), "without DRWA the factory is the native one")
	require.NoError(t, enabled.owner.BeginExecution())
	nativeStart, err := native.user.RootHash()
	require.NoError(t, err)
	enabledStart, err := enabled.user.RootHash()
	require.NoError(t, err)
	nativeJournal, enabledJournal := native.user.JournalLen(), enabled.user.JournalLen()

	run := func(input func() *vmcommon.ContractCallInput) *vmcommon.VMOutput {
		t.Helper()
		expected, nativeErr := native.system.RunSmartContractCall(input())
		actual, enabledErr := enabled.system.RunSmartContractCall(input())
		require.Equal(t, nativeErr, enabledErr)
		require.Equal(t, expected, actual)
		return actual
	}

	issue := func() *vmcommon.ContractCallInput {
		input := qualSP225ESDTCall("issue", []byte("OrdinaryToken"), []byte("ORDINARY"), big.NewInt(1000).Bytes(), []byte{2},
			[]byte("canPause"), []byte("true"), []byte("canFreeze"), []byte("true"), []byte("canWipe"), []byte("true"), []byte("canChangeOwner"), []byte("true"))
		input.CallValue = big.NewInt(1000)
		return input
	}
	issued := run(issue)
	t.Logf("native issue: code %s message %q, output accounts %d", issued.ReturnCode, issued.ReturnMessage, len(issued.OutputAccounts))
	token := qualSP225Ordinary
	for _, account := range issued.OutputAccounts {
		for _, transfer := range account.OutputTransfers {
			if parts := bytes.Split(transfer.Data, []byte("@")); len(parts) > 1 && string(parts[0]) == core.BuiltInFunctionESDTTransfer {
				decoded := make([]byte, len(parts[1])/2)
				for i := range decoded {
					var value byte
					for _, c := range parts[1][2*i : 2*i+2] {
						value <<= 4
						switch {
						case c >= '0' && c <= '9':
							value |= c - '0'
						case c >= 'a' && c <= 'f':
							value |= c - 'a' + 10
						}
					}
					decoded[i] = value
				}
				token = string(decoded)
			}
		}
	}
	t.Logf("ordinary token used for the matrix: %s", token)

	for _, function := range qualSP225PublicMutations {
		for _, shape := range []string{"native_input", "no_arguments", "nonzero_value", "no_gas"} {
			run(func() *vmcommon.ContractCallInput {
				input := qualSP225PublicCall(function, token)
				switch shape {
				case "no_arguments":
					input.Arguments = nil
				case "nonzero_value":
					input.CallValue = big.NewInt(1)
				case "no_gas":
					input.GasProvided = 0
				}
				return input
			})
		}
	}
	run(func() *vmcommon.ContractCallInput { return qualSP225ESDTCall("getTokenProperties", []byte(token)) })
	run(func() *vmcommon.ContractCallInput { return qualSP225ESDTCall("unknownEndpoint", []byte(token)) })

	t.Logf("V29 sp225-meta journal: native %d -> %d, enabled %d -> %d",
		nativeJournal, native.user.JournalLen(), enabledJournal, enabled.user.JournalLen())
	nativeRoot, err := native.user.Commit()
	require.NoError(t, err)
	enabledRoot, err := enabled.user.Commit()
	require.NoError(t, err)
	_, err = enabled.peer.Commit()
	require.NoError(t, err)
	require.Equal(t, nativeRoot, enabledRoot, "identical ordinary state delta")
	lanetV29Pin(t, "sp225-meta/native", nativeStart, nativeRoot)
	lanetV29Pin(t, "sp225-meta/enabled", enabledStart, enabledRoot)
	require.NoError(t, enabled.owner.Committed())
	require.NoError(t, enabled.owner.BeginExecution())
	run(func() *vmcommon.ContractCallInput { return qualSP225PublicCall("pause", token) })
}

// Copy of TestQualSP236InstalledMetaPublicCreatorTransferAndStop
// (qual_sp236_installed_test.go L57). The original compares outputs only, no
// root; the copy measures whether the nodes' state moved at all.
func TestQualLanetV29SP236InstalledMetaPublicCreatorTransferAndStopRootMoves(t *testing.T) {
	enabled, native := qualSP225MetaNode(t, true, qualSP236MetaStore(t)), qualSP225MetaNode(t, false, qualSP236MetaStore(t))
	require.NoError(t, enabled.owner.BeginExecution())
	nativeStart, err := native.user.RootHash()
	require.NoError(t, err)
	enabledStart, err := enabled.user.RootHash()
	require.NoError(t, err)
	creator, successor, third := bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	for family := range qualSP236Types {
		regulated, ordinary := qualSP235Token(true, family), qualSP235Token(false, family)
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
		calls := func() []*vmcommon.ContractCallInput {
			return []*vmcommon.ContractCallInput{
				qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), third, successor),
				qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), creator, successor),
				qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), creator, third),
				qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), successor, creator),
				qualSP225ESDTCall("stopNFTCreate", []byte(ordinary)),
				qualSP225ESDTCall("stopNFTCreate", []byte(ordinary)),
				qualSP225ESDTCall("transferNFTCreateRole", []byte(ordinary), creator, successor),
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
	nativeRoot, err := native.user.Commit()
	require.NoError(t, err)
	enabledRoot, err := enabled.user.Commit()
	require.NoError(t, err)
	lanetV29Pin(t, "sp236-meta/native", nativeStart, nativeRoot)
	lanetV29Pin(t, "sp236-meta/enabled", enabledStart, enabledRoot)
}

// Copy of TestQualSP225InstalledShardRoutes/<route>/ordinary_equals_the_node_without_drwa
// (qual_sp225_installed_shard_test.go L197).
func TestQualLanetV29SP225InstalledShardOrdinaryRoutesRootMoves(t *testing.T) {
	resolved := func() *qualSP225RegistrySource {
		return &qualSP225RegistrySource{regulated: map[string]bool{qualSP225Regulated: true}}
	}
	for route := range (&qualSP225Shard{}).routes(qualSP225Ordinary) {
		t.Run(route+"/ordinary_equals_the_node_without_drwa", func(t *testing.T) {
			enabled, native := qualSP225ShardNode(t, true, resolved()), qualSP225ShardNode(t, false, nil)
			nativeStart, err := native.store.RootHash()
			require.NoError(t, err)
			enabledStart, err := enabled.store.RootHash()
			require.NoError(t, err)
			for _, token := range []string{qualSP225Ordinary, "UNKNOWN-abcdef"} {
				expected, nativeErr := native.hook.ProcessBuiltInFunction(native.routes(token)[route])
				actual, enabledErr := enabled.hook.ProcessBuiltInFunction(enabled.routes(token)[route])
				require.Equal(t, nativeErr, enabledErr, token)
				require.Equal(t, expected, actual, token)
			}
			require.Positive(t, enabled.source.asked)
			nativeRoot, err := native.store.Commit()
			require.NoError(t, err)
			enabledRoot, err := enabled.store.Commit()
			require.NoError(t, err)
			require.Equal(t, nativeRoot, enabledRoot)
			if route == "transfer" || route == "multi_transfer" {
				require.EqualValues(t, 90, enabled.balance(t, enabled.sender, qualSP225Ordinary), "the ordinary effect really happened")
				require.EqualValues(t, 10, enabled.balance(t, enabled.another, qualSP225Ordinary))
			}
			lanetV29Pin(t, "sp225-shard/"+route+"/native", nativeStart, nativeRoot)
			lanetV29Pin(t, "sp225-shard/"+route+"/enabled", enabledStart, enabledRoot)
		})
	}
}

// Copy of TestQualSP235InstalledShardOrdinaryNonceFamiliesEqualTheNodeWithoutDRWA
// (qual_sp235_installed_shard_test.go L226). The original already asserts that
// the enabled node's root moved; the copy records both nodes.
func TestQualLanetV29SP235InstalledShardOrdinaryNonceFamiliesRootMoves(t *testing.T) {
	enabled, native := qualSP235ShardNode(t, true), qualSP235ShardNode(t, false)
	start, err := enabled.store.RootHash()
	require.NoError(t, err)
	nativeStart, err := native.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, nativeStart, start, "both nodes start from the same committed state")

	for family := range qualSP235Families {
		token := qualSP235Token(false, family)
		calls := func(n *qualSP235Shard) []*vmcommon.ContractCallInput {
			list := []*vmcommon.ContractCallInput{
				n.create(token, qualSP235Quantity(family)), n.create(token, 0),
				n.call(core.BuiltInFunctionMultiESDTNFTTransfer, n.sender, n.another, []byte{3},
					[]byte(token), []byte{3}, []byte{1}, []byte(token), []byte{1}, []byte{1}, []byte(token), []byte{2}, []byte{1}),
				n.call(core.BuiltInFunctionMultiESDTNFTTransfer, n.sender, n.another, []byte{2},
					[]byte(token), []byte{4}, []byte{1}, []byte(token), []byte{9}, []byte{1}),
			}
			for _, nonce := range []uint64{0, 1, 2, 4, 5, math.MaxUint64} {
				ops := n.operations(token, nonce)
				for _, name := range []string{"add_quantity", "transfer", "burn", "add_uri", "update_attributes"} {
					list = append(list, ops[name])
				}
			}
			return list
		}
		expected, actual := calls(native), calls(enabled)
		succeeded := 0
		for i := range expected {
			want, nativeErr := native.hook.ProcessBuiltInFunction(expected[i])
			got, enabledErr := enabled.hook.ProcessBuiltInFunction(actual[i])
			require.Equal(t, nativeErr, enabledErr, "%s call %d %s", family, i, expected[i].Function)
			require.Equal(t, want, got, "%s call %d %s", family, i, expected[i].Function)
			if nativeErr == nil {
				succeeded++
			}
		}
		require.Greater(t, succeeded, 4, "%s: the ordinary effects really happened", family)
		require.Less(t, succeeded, len(expected), "%s: native refusals are compared too", family)
	}
	require.Positive(t, enabled.source.asked)
	nativeRoot, err := native.store.Commit()
	require.NoError(t, err)
	enabledRoot, err := enabled.store.Commit()
	require.NoError(t, err)
	require.Equal(t, nativeRoot, enabledRoot)
	require.NotEqual(t, start, enabledRoot)
	lanetV29Pin(t, "sp235-shard/native", nativeStart, nativeRoot)
	lanetV29Pin(t, "sp235-shard/enabled", start, enabledRoot)
}
