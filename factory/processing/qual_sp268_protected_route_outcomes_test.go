package processing

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-68 finding I2 (117f88d06e): the behavioural index names a test for
// every PROTECTED_* reachability row; these tests execute the protected
// route on the node the production factory builds and assert its outcome:
// the refusal, an unchanged committed root, an empty journal and the
// unchanged token or DRWA state. The binding of each PROTECTED_* row to one
// of these tests is TestQualSP268I2ProtectedRowsHaveOutcomeTests
// (factory/core).

// The PROTECTED_ADMIN built-ins of inventory_01 (builtin_factory layer).
var qualSP268ProtectedAdminBuiltins = []string{
	core.BuiltInFunctionSetESDTRole,
	core.BuiltInFunctionUnSetESDTRole,
	core.BuiltInFunctionESDTLocalBurn,
	core.BuiltInFunctionESDTLocalMint,
	core.BuiltInFunctionESDTNFTAddQuantity,
	core.BuiltInFunctionESDTNFTBurn,
	core.BuiltInFunctionESDTNFTCreate,
	core.BuiltInFunctionESDTNFTCreateRoleTransfer,
	core.BuiltInFunctionESDTNFTUpdateAttributes,
	core.BuiltInFunctionESDTNFTAddURI,
	vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll,
	core.ESDTSetTokenType,
	core.ESDTMetaDataRecreate,
	core.ESDTMetaDataUpdate,
	core.ESDTSetNewURIs,
	core.ESDTModifyRoyalties,
	core.ESDTModifyCreator,
}

// qualSP268AccountState is every key of the token and its roles for the
// accounts a built-in call can touch.
func qualSP268AccountState(t *testing.T, n *qualSP225Shard, token string) [][][]byte {
	t.Helper()
	keys := [][]byte{qualSP225TokenKey(token), []byte(core.ProtectedKeyPrefix + core.ESDTRoleIdentifier + core.ESDTKeyIdentifier + token),
		append(qualSP225TokenKey(token), 1)}
	var out [][][]byte
	for _, address := range [][]byte{n.sender, n.another, core.SystemAccountAddress} {
		out = append(out, qualSP268Record(t, n.store, address, keys...))
	}
	return out
}

// PROTECTED_ADMIN: each built-in naming the regulated token, from a user, the
// metachain ESDT system contract and another user, is refused by the
// admission with the deterministic regulated-token error before any account
// is written; the node without DRWA applies at least one of them.
func TestQualSP268ProtectedAdminBuiltinsRefusedOnInstalledShard(t *testing.T) {
	resolved := func() *qualSP225RegistrySource {
		return &qualSP225RegistrySource{regulated: map[string]bool{qualSP225Regulated: true}}
	}
	require.Len(t, qualSP268ProtectedAdminBuiltins, 17)
	callers := map[string]func(n *qualSP225Shard) []byte{
		"user":       func(n *qualSP225Shard) []byte { return n.sender },
		"esdt_sc":    func(*qualSP225Shard) []byte { return bytes.Clone(core.ESDTSCAddress) },
		"other_user": func(n *qualSP225Shard) []byte { return n.another },
	}
	nativeApplies := 0
	for _, name := range qualSP268ProtectedAdminBuiltins {
		for label, caller := range callers {
			name, caller := name, caller
			t.Run(name+"/"+label, func(t *testing.T) {
				n := qualSP225ShardNode(t, true, resolved())
				_, err := n.hook.GetBuiltinFunctionsContainer().Get(name)
				require.NoError(t, err, "%s is loaded", name)
				start, err := n.store.RootHash()
				require.NoError(t, err)
				before := qualSP268AccountState(t, n, qualSP225Regulated)

				output, err := n.hook.ProcessBuiltInFunction(qualSP268ShardCall(n, caller(n), name, qualSP225Regulated))
				require.EqualError(t, err, drwa.ErrRegulatedTokenOperation.Error()+": "+name)
				require.ErrorIs(t, err, drwa.ErrRegulatedTokenOperation)
				require.False(t, errors.Is(err, vm.ErrDRWAExecution), "owner rule 77 A")
				require.Nil(t, output)
				require.Zero(t, n.store.JournalLen())
				root, err := n.store.Commit()
				require.NoError(t, err)
				require.Equal(t, start, root)
				require.Equal(t, before, qualSP268AccountState(t, n, qualSP225Regulated))

				native := qualSP225ShardNode(t, false, nil)
				nativeOutput, nativeErr := native.hook.ProcessBuiltInFunction(qualSP268ShardCall(native, caller(native), name, qualSP225Regulated))
				if nativeErr == nil && nativeOutput != nil && nativeOutput.ReturnCode == vmcommon.Ok {
					nativeApplies++
				}
			})
		}
	}
	require.Positive(t, nativeApplies, "the refusal is DRWA's: the node without DRWA applies some of these calls")
}

// qualSP268SelfAuthNode is the enforced shard node of
// TestQualSP268I2NamedDRWABuiltinsRefusePublicCalls: the registered token, an
// evaluated header and the setup shard bound to it.
func qualSP268SelfAuthNode(t *testing.T) *qualSP222Shard {
	t.Helper()
	n := qualSP238SShardNode(t, true, qualSP238SAuthorityBounds)
	require.NoError(t, n.handler.BeginExecution())
	delta := qualSP237Seal([]byte(qualSP222Fresh), make([]byte, 8), make([]byte, 8))
	delta.Function = drwa.RegistryDeltaFunctionName
	_, err := n.hook.ProcessBuiltInFunction(delta)
	require.NoError(t, err, "the authenticated delta registers the token")
	_, err = n.store.Commit()
	require.NoError(t, err)
	require.NoError(t, n.handler.Committed())
	_, end, err := qualSP224Evaluate(t, n.hook, qualSP224Header(0, 12, 440, 1234567))
	require.NoError(t, err)
	t.Cleanup(end)
	require.NoError(t, n.pcf.bindDRWASetupShardTime(n.hook, n.store))
	return n
}

func qualSP268Uint64(value uint64) []byte { return binary.BigEndian.AppendUint64(nil, value) }

// PROTECTED_SELF_AUTH: each self-authenticating DRWA built-in, called with the
// exact form of its authentic leg (asynchronous call, zero value, the
// argument shape, the shard's registry system address as recipient) and only
// the caller changed, is refused at its entry with its own bare error, nothing
// loaded for writing and nothing committed. Control: the authentic caller
// (the metachain ESDT system contract) passes the entry check with the same
// call, so the caller alone is what refuses it.
func TestQualSP268ProtectedSelfAuthBuiltinsRefuseForeignCaller(t *testing.T) {
	token := []byte(qualSP222Fresh)
	limit := qualSP268Uint64(40)
	cases := []struct {
		name     string
		refusal  error
		argument func() [][]byte
	}{
		{drwa.AdminEffectFunctionName, drwa.ErrInvalidAdminEffect, func() [][]byte { return [][]byte{[]byte("envelope")} }},
		{drwa.ActivationStateFunctionName, drwa.ErrActivationState, func() [][]byte {
			return [][]byte{token, []byte("binding"), []byte("record"), []byte("body"), []byte("material"), limit}
		}},
		{drwa.BootstrapStateFunctionName, drwa.ErrBootstrapState, func() [][]byte {
			return [][]byte{token, []byte("binding"), []byte("intent"), []byte("FNG"), []byte("profile"), []byte("manager"),
				[]byte("effect-0"), []byte("effect-1"), []byte("schema"), []byte("network"), []byte("material"), limit}
		}},
		{drwa.LifecycleSealFunctionName, drwa.ErrLifecycleSeal, func() [][]byte {
			return [][]byte{token, qualSP268Uint64(0), []byte("SEALED"), limit}
		}},
		{drwa.RegistryDeltaFunctionName, drwa.ErrInvalidRegistryDelta, func() [][]byte {
			return [][]byte{[]byte("CTRLSP268-abcdef"), qualSP268Uint64(1), qualSP268Uint64(1)}
		}},
		{drwa.SetupPhaseFunctionName, drwa.ErrSetupShard, func() [][]byte {
			return [][]byte{token, qualSP268Uint64(0), []byte("SETUP"), []byte("binding"), qualSP268Uint64(40)}
		}},
	}
	call := func(name string, caller []byte, arguments [][]byte) *vmcommon.ContractCallInput {
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(caller), CallValue: big.NewInt(0),
			GasProvided: 500, CallType: vmData.AsynchronousCall, Arguments: arguments, CurrentTxHash: []byte("sp268-protected")},
			RecipientAddr: qualSP232System(), Function: name}
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			n := qualSP268SelfAuthNode(t)
			if tc.name == drwa.AdminEffectFunctionName {
				// The leg's network domain is that of the deployment identity
				// the node has open (TestQualSP232LegThroughTheInstalledHook).
				identity := qualA77Identity(t)
				unit, err := n.pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(),
					identity, qualA77IdentityFresh(identity))
				require.NoError(t, err)
				t.Cleanup(func() { _ = unit.Close() })
				require.NotEmpty(t, n.pcf.drwaDomain())
			}
			// Callers whose account exists on the shard, so that the hook
			// reaches the function's own entry check (a caller without an
			// account is refused earlier, by the native account load).
			callers := map[string][]byte{"user": n.sender, "system_account": core.SystemAccountAddress}
			for label, caller := range callers {
				_, err := n.store.GetExistingAccount(caller)
				require.NoError(t, err, "%s: the caller's account exists", label)
			}
			for label, caller := range callers {
				root, err := n.store.RootHash()
				require.NoError(t, err)
				output, err := n.hook.ProcessBuiltInFunction(call(tc.name, caller, tc.argument()))
				require.Truef(t, err == tc.refusal, "%s/%s: the bare entry refusal, nothing else (err=%v)", tc.name, label, err)
				require.Nil(t, output, label)
				require.Zero(t, n.store.JournalLen(), "%s/%s: nothing loaded for writing", tc.name, label)
				after, err := n.store.Commit()
				require.NoError(t, err)
				require.Equal(t, root, after, "%s/%s: nothing committed", tc.name, label)
			}
			_, err := n.hook.ProcessBuiltInFunction(call(tc.name, core.ESDTSCAddress, tc.argument()))
			require.Falsef(t, err == tc.refusal, "control: the authentic caller passes the entry check (err=%v)", err)
		})
	}
}

// PROTECTED_RESERVED: the reserved native initial-supply name, in any form and
// from any caller, is refused on the enforced node with nothing written.
func TestQualSP268ProtectedReservedInitialSupplyRefused(t *testing.T) {
	n := qualSP268SelfAuthNode(t)
	_, err := n.builtIns.Get(drwa.NativeInitialSupplyFunctionName)
	require.NoError(t, err)
	contract := append(make([]byte, 8), append([]byte{5, 0}, bytes.Repeat([]byte{3}, 22)...)...)
	for callerLabel, caller := range map[string][]byte{"user": n.sender, "contract": contract, "esdt_sc": core.ESDTSCAddress} {
		for argumentLabel, arguments := range map[string][][]byte{"none": nil, "token": {[]byte(qualSP222Fresh)},
			"token_value": {[]byte(qualSP222Fresh), big.NewInt(10).Bytes()}} {
			for _, callType := range []vmData.CallType{vmData.DirectCall, vmData.AsynchronousCall} {
				label := callerLabel + "/" + argumentLabel + "/" + callType.ToString()
				root, err := n.store.RootHash()
				require.NoError(t, err)
				output, err := n.hook.ProcessBuiltInFunction(&vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(caller),
					CallValue: big.NewInt(0), GasProvided: 100000000, CallType: callType, Arguments: arguments},
					RecipientAddr: bytes.Clone(n.sender), Function: drwa.NativeInitialSupplyFunctionName})
				require.EqualError(t, err, "DRWA native operation refused", label)
				require.False(t, errors.Is(err, vm.ErrDRWAExecution), "%s: owner rule 77 A", label)
				require.Nil(t, output, label)
				require.Zero(t, n.store.JournalLen(), label)
				after, err := n.store.Commit()
				require.NoError(t, err)
				require.Equal(t, root, after, label)
			}
		}
	}
}

// PROTECTED_LEASE and PROTECTED_CALLBACK: every lease-bound ESDT system
// contract function and callBack, without a lease, from an arbitrary account
// and from the token owner.
//   - At the installed system VM's raw entry (RunSmartContractCall, which
//     reaches the lease services only through RunSmartContractCallWithDRWA,
//     vm/process/systemVM.go L123-135 and L356): the contract's own answer to a
//     function it does not dispatch, FunctionNotFound "invalid method to
//     call", no error, no output account, log or return data, and nothing
//     loaded for writing at that point (journal empty, roots and token
//     record unchanged).
//   - As a metachain transaction: an ordinary failed transaction (owner rule
//     77 A), UserError and no error, one signalError log naming the caller
//     and that message, no result, and exactly the journal, logs and results
//     of the node without DRWA for the same transaction; after the commit
//     the user and peer roots and the token record are unchanged.
func TestQualSP268ProtectedMetaLeaseAndCallbackRefused(t *testing.T) {
	names := append(vm.DRWALeaseOperationFunctions(), "callBack")
	require.Len(t, names, 10)
	regulated := qualSP268MetaToken(true, "F")
	callers := map[string][]byte{"arbitrary": bytes.Repeat([]byte{9}, 32), "token_owner": bytes.Repeat([]byte{1}, 32)}
	for _, name := range names {
		for callerLabel, caller := range callers {
			for _, arguments := range [][][]byte{nil, {[]byte(regulated)}, {[]byte(regulated), bytes.Repeat([]byte{7}, 32), {1}}} {
				name, caller, arguments := name, caller, arguments
				t.Run(name+"/"+callerLabel+"/"+hex.EncodeToString([]byte{byte(len(arguments))}), func(t *testing.T) {
					input := func() *vmcommon.ContractCallInput {
						call := qualSP225ESDTCall(name, arguments...)
						call.CallerAddr = bytes.Clone(caller)
						return call
					}

					// The raw entry of the installed system VM.
					direct := qualLanetP43MetaNodeOver(t, true, qualSP268MetaStore(t))
					require.NoError(t, direct.owner.BeginExecution())
					start, err := direct.user.RootHash()
					require.NoError(t, err)
					peerStart, err := direct.peer.RootHash()
					require.NoError(t, err)
					before := qualSP268MetaRecord(t, direct, regulated)
					output, err := direct.system.RunSmartContractCall(input())
					require.NoError(t, err)
					require.Equal(t, &vmcommon.VMOutput{ReturnCode: vmcommon.FunctionNotFound, ReturnMessage: "invalid method to call",
						GasRefund: big.NewInt(0)}, qualSP268NoEmptyCollections(output))
					require.Zero(t, direct.user.JournalLen(), "nothing is loaded for writing at the refusal")
					require.Zero(t, direct.peer.JournalLen())
					root, err := direct.user.RootHash()
					require.NoError(t, err)
					require.Equal(t, start, root)
					peerRoot, err := direct.peer.RootHash()
					require.NoError(t, err)
					require.Equal(t, peerStart, peerRoot)
					require.Equal(t, before, qualSP268MetaRecord(t, direct, regulated))

					// The transaction, on the enforced node and on the node
					// without DRWA.
					enabled := qualLanetP43MetaNodeOver(t, true, qualSP268MetaStore(t))
					require.NoError(t, enabled.owner.BeginExecution())
					native := qualLanetP43MetaNodeOver(t, false, qualSP268MetaStore(t))
					start, err = enabled.user.RootHash()
					require.NoError(t, err)
					peerStart, err = enabled.peer.RootHash()
					require.NoError(t, err)
					peerStart = bytes.Clone(peerStart)
					peerJournal := enabled.peer.JournalLen()
					require.Zero(t, peerJournal)
					nativePeerStart, err := native.peer.RootHash()
					require.NoError(t, err)
					nativePeerStart = bytes.Clone(nativePeerStart)
					nativePeerJournal := native.peer.JournalLen()
					require.Zero(t, nativePeerJournal)
					process, recorder := qualLanetP43MetaTxs(t, enabled)
					code, err := process(qualLanetP43TxOf(input(), 0))
					journal := enabled.user.JournalLen()
					require.NoError(t, err, "owner rule 77 A: an ordinary failed transaction")
					require.Equal(t, vmcommon.UserError, code)
					require.Empty(t, recorder.results, "no result")
					require.Len(t, recorder.logs, 1)
					require.Equal(t, "signalError", string(recorder.logs[0].Identifier))
					require.Equal(t, [][]byte{caller, []byte("invalid method to call")}, recorder.logs[0].Topics)
					require.Equal(t, peerJournal, enabled.peer.JournalLen(), "peer journal unchanged at refusal, before commit")
					peerAtRefusal, e := enabled.peer.RootHash()
					require.NoError(t, e)
					require.Equal(t, peerStart, peerAtRefusal, "peer root unchanged at refusal, before commit")
					nativeProcess, nativeRecorder := qualLanetP43MetaTxs(t, native)
					nativeCode, nativeErr := nativeProcess(qualLanetP43TxOf(input(), 0))
					require.Equal(t, nativeCode, code)
					require.Equal(t, nativeErr, err)
					require.Equal(t, native.user.JournalLen(), journal, "exactly the native failed transaction's journal at the refusal")
					require.Equal(t, nativePeerJournal, native.peer.JournalLen(), "native peer journal unchanged before commit")
					nativePeerAtRefusal, e := native.peer.RootHash()
					require.NoError(t, e)
					require.Equal(t, nativePeerStart, nativePeerAtRefusal, "native peer root unchanged before commit")
					require.Equal(t, native.peer.JournalLen(), enabled.peer.JournalLen(), "exactly the native peer journal at refusal")
					require.Equal(t, nativeRecorder.logs, recorder.logs)
					require.Equal(t, nativeRecorder.results, recorder.results)
					root, err = enabled.user.Commit()
					require.NoError(t, err)
					require.Equal(t, start, root, "the user root is unchanged")
					peerRoot, err = enabled.peer.Commit()
					require.NoError(t, err)
					require.Equal(t, peerStart, peerRoot, "the peer root is unchanged")
					require.NoError(t, enabled.owner.Committed())
					require.Equal(t, before, qualSP268MetaRecord(t, enabled, regulated))
				})
			}
		}
	}
}

// PROTECTED_GUARD SaveNFTMetaDataToSystemAccount: on the installed shard hook,
// while DRWA is enforced, the configuration in which the native metadata save
// would write is refused as a DRWA execution error with nothing written; the
// configurations in which it is inert return without writing.
func TestQualSP268ProtectedMetaDataSaveOnInstalledShard(t *testing.T) {
	for _, tc := range []struct {
		name    string
		flags   []core.EnableEpochFlag
		refused bool
	}{
		{"writing_configuration_refused", []core.EnableEpochFlag{common.SaveToSystemAccountFlag}, true},
		{"inert_send_always", []core.EnableEpochFlag{common.SaveToSystemAccountFlag, common.SendAlwaysFlag}, false},
		{"inert_before_save_flag", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := qualSP225ShardNode(t, true, &qualSP225RegistrySource{regulated: map[string]bool{qualSP225Regulated: true}})
			flags, ok := n.pcf.coreData.EnableEpochsHandler().(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
			require.True(t, ok)
			flags.AddActiveFlags(tc.flags...)
			start, err := n.store.RootHash()
			require.NoError(t, err)
			before := qualSP268AccountState(t, n, qualSP225Regulated)
			tx := &transaction.Transaction{SndAddr: n.another, RcvAddr: n.sender, Value: big.NewInt(0),
				Data: []byte(core.BuiltInFunctionESDTNFTTransfer + "@" + hex.EncodeToString([]byte(qualSP225Regulated)) + "@01@0a@" + hex.EncodeToString(n.sender))}
			err = n.hook.SaveNFTMetaDataToSystemAccount(tx)
			if tc.refused {
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
			} else {
				require.NoError(t, err)
			}
			require.Zero(t, n.store.JournalLen())
			root, err := n.store.Commit()
			require.NoError(t, err)
			require.Equal(t, start, root)
			require.Equal(t, before, qualSP268AccountState(t, n, qualSP225Regulated))
		})
	}
}

// PROTECTED_GUARD WithDRWAAccountDeletion: on the installed metachain system
// VM, a deletion batch naming the protected system account is refused with
// the bare ErrNotAllowedToWriteUnderProtectedKey before the deletion runs:
// nothing is written at the refusal (journal empty, root and the protected
// account's data unchanged), nothing is committed and nothing is latched; an
// ordinary batch runs the deletion once.
func TestQualSP268ProtectedAccountDeletionOnInstalledSystemVM(t *testing.T) {
	enabled := qualLanetP43MetaNodeOver(t, true, qualSP268MetaStore(t))
	require.NoError(t, enabled.owner.BeginExecution())
	guard, ok := enabled.system.(vm.DRWAAccountDeletionGuard)
	require.True(t, ok, "the installed system VM is the deletion guard")
	start, err := enabled.user.RootHash()
	require.NoError(t, err)
	system, err := enabled.user.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	systemRoot := bytes.Clone(system.(state.UserAccountHandler).GetRootHash())
	for label, batch := range map[string][][]byte{
		"system_account":       {bytes.Clone(core.SystemAccountAddress)},
		"ordinary_then_system": {bytes.Repeat([]byte{9}, 32), bytes.Clone(core.SystemAccountAddress)},
	} {
		calls := 0
		err = guard.WithDRWAAccountDeletion(enabled.user, batch, func() error { calls++; return nil })
		require.Truef(t, err == process.ErrNotAllowedToWriteUnderProtectedKey, "%s: the bare protected-key refusal (err=%v)", label, err)
		require.Zero(t, calls, "%s: the deletion never runs", label)
		require.Zero(t, enabled.user.JournalLen(), "%s: nothing is written at the refusal", label)
		root, rootErr := enabled.user.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, start, root, label)
		system, err = enabled.user.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, err, "%s: the protected account still exists", label)
		require.Equal(t, systemRoot, system.(state.UserAccountHandler).GetRootHash(), "%s: its data is unchanged", label)
		root, commitErr := enabled.user.Commit()
		require.NoError(t, commitErr)
		require.Equal(t, start, root, label)
	}
	calls := 0
	require.NoError(t, guard.WithDRWAAccountDeletion(enabled.user, [][]byte{bytes.Repeat([]byte{9}, 32)}, func() error { calls++; return nil }),
		"no failure is latched by the refusals")
	require.Equal(t, 1, calls, "an ordinary batch runs the deletion once")
}

// qualSP268MetaCallerShard places the metachain ESDT system contract on the
// metachain for the node's shard coordinator, as qualSP238SShardNode does, so
// that the native built-ins see it as the cross-shard caller it is.
func qualSP268MetaCallerShard(n *qualSP225Shard) *qualSP225Shard {
	n.pcf.bootstrapComponents.ShardCoordinator().(*testscommon.ShardsCoordinatorMock).ComputeIdCalled = func(address []byte) uint32 {
		if bytes.Equal(address, core.ESDTSCAddress) {
			return core.MetachainShardId
		}
		return 0
	}
	return n
}

// T08/RAW for the account-scoped administration built-ins: ESDTFreeze,
// ESDTUnFreeze and ESDTWipe take the identifier optionally followed by the
// nonce bytes of one NFT. Called by the metachain ESDT system contract (the
// caller the native built-ins accept) for a holder of the regulated token,
// the nonce-suffixed identifier is refused exactly as the bare identifier is,
// with nothing written; the node without DRWA applies the same calls.
func TestQualSP268AccountAdminNonceSuffixedIdentifierRefused(t *testing.T) {
	resolved := func() *qualSP225RegistrySource {
		return &qualSP225RegistrySource{regulated: map[string]bool{qualSP225Regulated: true}}
	}
	nativeApplies := 0
	for _, function := range []string{core.BuiltInFunctionESDTFreeze, core.BuiltInFunctionESDTUnFreeze, core.BuiltInFunctionESDTWipe} {
		for label, identifier := range map[string][]byte{
			"bare":         []byte(qualSP225Regulated),
			"nonce_1":      append([]byte(qualSP225Regulated), 1),
			"nonce_2bytes": append([]byte(qualSP225Regulated), 1, 0),
		} {
			function, identifier := function, identifier
			t.Run(function+"/"+label, func(t *testing.T) {
				call := func(n *qualSP225Shard) *vmcommon.ContractCallInput {
					input := n.call(function, n.sender, bytes.Clone(identifier))
					input.CallerAddr = bytes.Clone(core.ESDTSCAddress)
					return input
				}
				n := qualSP268MetaCallerShard(qualSP225ShardNode(t, true, resolved()))
				start, err := n.store.RootHash()
				require.NoError(t, err)
				before := qualSP268AccountState(t, n, qualSP225Regulated)
				output, err := n.hook.ProcessBuiltInFunction(call(n))
				require.EqualError(t, err, drwa.ErrRegulatedTokenOperation.Error()+": "+function)
				require.Nil(t, output)
				require.Zero(t, n.store.JournalLen())
				root, err := n.store.Commit()
				require.NoError(t, err)
				require.Equal(t, start, root)
				require.Equal(t, before, qualSP268AccountState(t, n, qualSP225Regulated))

				native := qualSP268MetaCallerShard(qualSP225ShardNode(t, false, nil))
				nativeStart, err := native.store.RootHash()
				require.NoError(t, err)
				nativeOutput, nativeErr := native.hook.ProcessBuiltInFunction(call(native))
				nativeRoot, err := native.store.Commit()
				require.NoError(t, err)
				if nativeErr == nil && nativeOutput != nil && nativeOutput.ReturnCode == vmcommon.Ok && !bytes.Equal(nativeStart, nativeRoot) {
					nativeApplies++
				}
			})
		}
	}
	t.Logf("SP2-68 account administration: the node without DRWA applies %d of the refused calls", nativeApplies)
	require.Positive(t, nativeApplies, "the refusal is DRWA's")
}

// qualSP268NoEmptyCollections maps the empty collections of a VM output to
// nil, so that an output is compared field by field with the expected one.
func qualSP268NoEmptyCollections(output *vmcommon.VMOutput) *vmcommon.VMOutput {
	if output == nil {
		return nil
	}
	out := *output
	if len(out.ReturnData) == 0 {
		out.ReturnData = nil
	}
	if len(out.OutputAccounts) == 0 {
		out.OutputAccounts = nil
	}
	if len(out.DeletedAccounts) == 0 {
		out.DeletedAccounts = nil
	}
	if len(out.TouchedAccounts) == 0 {
		out.TouchedAccounts = nil
	}
	if len(out.Logs) == 0 {
		out.Logs = nil
	}
	return &out
}
