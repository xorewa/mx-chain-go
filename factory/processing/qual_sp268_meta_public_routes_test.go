package processing

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-68, Part A L6357-6365 item 17, SQ P17, DEFECTS item 29: every public
// ESDT System-SC mutation as a TRANSACTION through each metachain node's own
// transaction processor (qualLanetP43MetaTxs), for a fungible and a
// semi-fungible family. On the enforced node, where the token is regulated,
// the transaction fails as an ordinary user error (owner rule 77 A: no
// vm.ErrDRWAExecution), the committed root is the root the node started from
// and the token record is byte for byte the genesis record, so the NATIVE
// write is absent - not only DRWA's own (SP2-25 showed the journal empty after
// a raw system-VM call). Every controlChanges -> upgradeProperties property is
// attempted in both polarities (item 17: cannot alter TERMINAL_SAFE_V1). The
// ordinary twin of each call gives the code, error and committed root of the
// node without DRWA. SP2-36 did this for stopNFTCreate and
// transferNFTCreateRole only.

type qualSP268MetaCase struct {
	label string
	call  func(token string) *vmcommon.ContractCallInput
}

func qualSP268MetaCases() []qualSP268MetaCase {
	var cases []qualSP268MetaCase
	for _, function := range qualSP225PublicMutations {
		function := function
		cases = append(cases, qualSP268MetaCase{function, func(token string) *vmcommon.ContractCallInput {
			return qualSP225PublicCall(function, token)
		}})
	}
	// P17 names this role value exactly. The generic public-mutation cases use
	// NFTCreate, so retain them and add the transfer-role assignment twins.
	for _, function := range []string{"setSpecialRole", "unSetSpecialRole"} {
		function := function
		cases = append(cases, qualSP268MetaCase{function + "/ESDTTransferRole", func(token string) *vmcommon.ContractCallInput {
			return qualSP225ESDTCall(function, []byte(token), bytes.Repeat([]byte{2}, 32), []byte(core.ESDTRoleTransfer))
		}})
	}
	for _, property := range []string{"canUpgrade", "canAddSpecialRoles", "canChangeOwner", "canTransferNFTCreateRole",
		"canPause", "canFreeze", "canWipe", "canMint", "canBurn", "canCreateMultiShard"} {
		for _, value := range []string{"true", "false"} {
			property, value := property, value
			cases = append(cases, qualSP268MetaCase{"controlChanges/" + property + "=" + value, func(token string) *vmcommon.ContractCallInput {
				return qualSP225ESDTCall("controlChanges", []byte(token), []byte(property), []byte(value))
			}})
		}
	}
	return cases
}

type qualSP268MetaOutcome struct {
	code    vmcommon.ReturnCode
	err     error
	root    []byte
	results [][]byte
}

func qualSP268RunMeta(t *testing.T, node *qualSP225Node, input *vmcommon.ContractCallInput) qualSP268MetaOutcome {
	t.Helper()
	process, recorder := qualLanetP43MetaTxs(t, node)
	code, err := process(qualLanetP43TxOf(input, 0))
	var results [][]byte
	for _, result := range recorder.results {
		results = append(results, bytes.Clone(result.GetData()))
	}
	root, commitErr := node.user.Commit()
	require.NoError(t, commitErr)
	_, commitErr = node.peer.Commit()
	require.NoError(t, commitErr)
	if node.owner != nil {
		require.NoError(t, node.owner.Committed())
	}
	return qualSP268MetaOutcome{code, err, root, results}
}

func TestQualSP268InstalledMetaEveryPublicMutationAsTransaction(t *testing.T) {
	cases := qualSP268MetaCases()
	require.Len(t, cases, len(qualSP225PublicMutations)+22)
	nativeAccepts, nativeNoOps, total := 0, 0, 0
	for _, family := range []string{"F", "S"} {
		for _, tc := range cases {
			label := family + "/" + tc.label
			t.Run(label, func(t *testing.T) {
				regulated, ordinary := qualSP268MetaToken(true, family), qualSP268MetaToken(false, family)
				enabled := qualLanetP43MetaNodeOver(t, true, qualSP268MetaStore(t))
				native := qualLanetP43MetaNodeOver(t, false, qualSP268MetaStore(t))
				require.NoError(t, enabled.owner.BeginExecution())
				start, err := enabled.user.RootHash()
				require.NoError(t, err)
				nativeStart, err := native.user.RootHash()
				require.NoError(t, err)
				require.Equal(t, nativeStart, start)
				before := qualSP268MetaRecord(t, enabled, regulated)
				require.NotEmpty(t, before)

				denied := qualSP268RunMeta(t, enabled, tc.call(regulated))
				require.NoError(t, denied.err, "an ordinary failed transaction, never a block failure")
				require.False(t, errors.Is(denied.err, vm.ErrDRWAExecution))
				require.Equal(t, vmcommon.UserError, denied.code)
				require.Equal(t, start, denied.root, "nothing of it on the enforced node")
				require.Equal(t, before, qualSP268MetaRecord(t, enabled, regulated), "the token record is unchanged")
				for _, result := range denied.results {
					require.NotContains(t, string(result), hex.EncodeToString([]byte(regulated)), "%s: no shard effect is sent for the token", label)
				}

				accepted := qualSP268RunMeta(t, native, tc.call(regulated))
				total++
				if accepted.code == vmcommon.Ok {
					nativeAccepts++
					// The native effect is a record write, a shard output naming
					// the token, or both (freeze/wipe write only an output; an
					// idempotent property change rewrites identical bytes).
					sent := false
					for _, result := range accepted.results {
						sent = sent || strings.Contains(string(result), hex.EncodeToString([]byte(regulated)))
					}
					if bytes.Equal(nativeStart, accepted.root) && !sent {
						nativeNoOps++
					}
				}

				// The ordinary twin on both nodes, from the states they now
				// have (equal: the denial and the native call touched only the
				// regulated record, and on the enforced node nothing at all).
				enabled = qualLanetP43MetaNodeOver(t, true, qualSP268MetaStore(t))
				native = qualLanetP43MetaNodeOver(t, false, qualSP268MetaStore(t))
				require.NoError(t, enabled.owner.BeginExecution())
				expected := qualSP268RunMeta(t, native, tc.call(ordinary))
				actual := qualSP268RunMeta(t, enabled, tc.call(ordinary))
				require.Equal(t, expected.code, actual.code, label)
				require.Equal(t, expected.err, actual.err, label)
				require.Equal(t, expected.root, actual.root, "%s: the ordinary call commits what the node without DRWA commits", label)
			})
		}
	}
	t.Logf("SP2-68 meta: %d regulated transactions denied with the record unchanged and no token output; the node without DRWA accepts %d of them (%d of those change nothing)", total, nativeAccepts, nativeNoOps)
	require.Positive(t, nativeAccepts)
}

// The DRWA-owned metachain endpoints (reachability layer drwa_meta_endpoints)
// as raw transactions from an arbitrary account, without a lease, an
// installed owner's admission or a callback context: each is an ordinary
// failed transaction (owner rule 77 A) and commits nothing. The node without
// DRWA answers the same names as unknown functions; on the enforced node the
// outcome code is the same.
func TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls(t *testing.T) {
	names := append([]string(nil), vm.DRWALeaseOperationFunctions()...)
	names = append(names, drwa.RegistrationDriverFunctionNames()...)
	names = append(names, drwa.PhaseDriverFunctionNames()...)
	names = append(names, drwa.SetupPhaseOpenFunctionName, drwa.SetupPhaseRedriveFunctionName, drwa.LifecycleSealRedriveFunctionName, "callBack")
	require.Len(t, names, 23)
	regulated := qualSP268MetaToken(true, "F")
	outcomes := map[string]int{}
	for _, name := range names {
		for _, arguments := range [][][]byte{nil, {[]byte(regulated)}, {[]byte(regulated), bytes.Repeat([]byte{7}, 32), {1}}} {
			label := name + "/" + strings.Repeat("a", len(arguments))
			t.Run(label, func(t *testing.T) {
				enabled := qualLanetP43MetaNodeOver(t, true, qualSP268MetaStore(t))
				native := qualLanetP43MetaNodeOver(t, false, qualSP268MetaStore(t))
				require.NoError(t, enabled.owner.BeginExecution())
				start, err := enabled.user.RootHash()
				require.NoError(t, err)
				before := qualSP268MetaRecord(t, enabled, regulated)
				input := qualSP225ESDTCall(name, arguments...)
				input.CallerAddr = bytes.Repeat([]byte{9}, 32)

				refused := qualSP268RunMeta(t, enabled, input)
				require.NoError(t, refused.err, "owner rule 77 A: an ordinary failed transaction")
				require.NotEqual(t, vmcommon.Ok, refused.code)
				require.Equal(t, start, refused.root)
				require.Equal(t, before, qualSP268MetaRecord(t, enabled, regulated))
				outcomes[refused.code.String()]++

				unknown := qualSP268RunMeta(t, native, input)
				require.NoError(t, unknown.err)
				require.Equal(t, unknown.code, refused.code, "the same outcome as the native unknown function")
			})
		}
	}
	t.Logf("SP2-68 meta DRWA endpoints, raw: %v", outcomes)
}
