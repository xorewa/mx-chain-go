package processing

import (
	"bytes"
	"errors"
	"math/big"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-68, Part A L6357-6365 item 17 and SQ P17: every public token built-in
// of the loaded container, called well formed through the hook the
// production shard VM factory builds (qualSP225ShardNode), from a user and
// from the metachain ESDT system contract address:
//   - naming the regulated token, it is refused with the deterministic
//     ErrRegulatedTokenOperation (owner rule 77 A: never vm.ErrDRWAExecution)
//     before any account is loaded or written (empty journal, unchanged
//     record bytes, unchanged root);
//   - naming an ordinary token, the DRWA node gives the output, error and
//     committed root of the node built without DRWA (shared route, INV-0);
//   - on the node without DRWA the same regulated call is recorded, so the
//     refusals that are DRWA's alone (native would apply them) are counted.
// SP2-25 covered four of these routes; SP2-38's sweep showed no content ends
// in the fatal class. This adds every route, both callers, the T08/RAW
// ESDTBurn and supply zero/malformed variants and the runtime unclassified
// built-in sentinel.

func qualSP268ShardArguments(function, token string, another []byte) (recipientIsCaller bool, arguments [][]byte) {
	id, ten, nonce := []byte(token), big.NewInt(10).Bytes(), []byte{1}
	switch function {
	case core.BuiltInFunctionESDTTransfer:
		return false, [][]byte{id, ten}
	case core.BuiltInFunctionESDTNFTTransfer:
		return true, [][]byte{id, nonce, ten, another}
	case core.BuiltInFunctionMultiESDTNFTTransfer:
		return true, [][]byte{another, {1}, id, {0}, ten}
	case core.BuiltInFunctionESDTNFTCreate:
		return true, [][]byte{id, ten, []byte("name"), big.NewInt(100).Bytes(), []byte("hash"), []byte("attributes"), []byte("uri")}
	case core.BuiltInFunctionESDTNFTAddQuantity, core.BuiltInFunctionESDTNFTBurn:
		return true, [][]byte{id, nonce, ten}
	case core.BuiltInFunctionESDTNFTUpdateAttributes:
		return true, [][]byte{id, nonce, []byte("attributes")}
	case core.BuiltInFunctionESDTNFTAddURI, core.ESDTSetNewURIs:
		return true, [][]byte{id, nonce, []byte("uri")}
	case core.BuiltInFunctionESDTNFTCreateRoleTransfer, vmcommon.BuiltInFunctionESDTTransferRoleAddAddress,
		vmcommon.BuiltInFunctionESDTTransferRoleDeleteAddress:
		return true, [][]byte{id, another}
	case core.BuiltInFunctionSetESDTRole, core.BuiltInFunctionUnSetESDTRole:
		return true, [][]byte{id, []byte(core.ESDTRoleTransfer)}
	case vmcommon.ESDTDeleteMetadata:
		return true, [][]byte{id, {1}, {1}, {2}}
	case vmcommon.ESDTAddMetadata:
		return true, [][]byte{id, {1}, []byte("metadata")}
	case core.ESDTSetTokenType:
		return true, [][]byte{id, []byte(core.FungibleESDT)}
	case core.ESDTMetaDataRecreate, core.ESDTMetaDataUpdate:
		return true, [][]byte{id, nonce, []byte("name"), big.NewInt(100).Bytes(), []byte("hash"), []byte("attributes"), []byte("uri")}
	case core.ESDTModifyRoyalties:
		return true, [][]byte{id, nonce, big.NewInt(100).Bytes()}
	case core.ESDTModifyCreator:
		return true, [][]byte{id, nonce}
	case core.BuiltInFunctionESDTLocalMint, core.BuiltInFunctionESDTLocalBurn, core.BuiltInFunctionESDTBurn:
		return true, [][]byte{id, ten}
	}
	// Pause/UnPause, Freeze/UnFreeze/Wipe, (Un)SetLimitedTransfer,
	// (Un)SetBurnRoleForAll: the identifier alone.
	return true, [][]byte{id}
}

func qualSP268ShardCall(n *qualSP225Shard, caller []byte, function, token string) *vmcommon.ContractCallInput {
	toCaller, arguments := qualSP268ShardArguments(function, token, n.another)
	recipient := n.another
	if toCaller {
		recipient = caller
	}
	input := n.call(function, recipient, arguments...)
	input.CallerAddr = bytes.Clone(caller)
	return input
}

// qualSP268PublicTokenBuiltins is the public token-bearing set of the node's
// container: every loaded built-in whose classification reads an identifier.
// The account-only nine take no token (TestQualSP225BuiltInTablesMatchInventoryAndContainer).
func qualSP268PublicTokenBuiltins(t *testing.T, n *qualSP225Shard) []string {
	t.Helper()
	accountOnly := map[string]bool{core.BuiltInFunctionClaimDeveloperRewards: true, core.BuiltInFunctionChangeOwnerAddress: true,
		core.BuiltInFunctionSetUserName: true, "DeleteUserName": true, core.BuiltInFunctionSaveKeyValue: true,
		core.BuiltInFunctionSetGuardian: true, core.BuiltInFunctionGuardAccount: true, core.BuiltInFunctionUnGuardAccount: true,
		core.BuiltInFunctionMigrateDataTrie: true}
	var names []string
	for name := range n.hook.GetBuiltinFunctionsContainer().Keys() {
		if !accountOnly[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func qualSP268Record(t *testing.T, store *state.AccountsDB, address []byte, keys ...[]byte) [][]byte {
	t.Helper()
	account, err := store.GetExistingAccount(address)
	if errors.Is(err, state.ErrAccNotFound) {
		return nil
	}
	require.NoError(t, err)
	values := make([][]byte, 0, len(keys))
	for _, key := range keys {
		value, _, err := account.(state.UserAccountHandler).RetrieveValue(key)
		require.NoError(t, err)
		values = append(values, bytes.Clone(value))
	}
	return values
}

func TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied(t *testing.T) {
	resolved := func() *qualSP225RegistrySource {
		return &qualSP225RegistrySource{regulated: map[string]bool{qualSP225Regulated: true}}
	}
	probe := qualSP225ShardNode(t, true, resolved())
	names := qualSP268PublicTokenBuiltins(t, probe)
	require.Len(t, names, 33, "the 30 token-bearing built-ins and the three transfers")
	regulatedKeys := [][]byte{qualSP225TokenKey(qualSP225Regulated),
		[]byte(core.ProtectedKeyPrefix + core.ESDTRoleIdentifier + core.ESDTKeyIdentifier + qualSP225Regulated)}

	callers := map[string]func(n *qualSP225Shard) []byte{
		"user":       func(n *qualSP225Shard) []byte { return n.sender },
		"esdt_sc":    func(*qualSP225Shard) []byte { return bytes.Clone(core.ESDTSCAddress) },
		"other_user": func(n *qualSP225Shard) []byte { return n.another },
	}
	nativeApplies := 0
	for _, name := range names {
		for label, caller := range callers {
			t.Run(name+"/"+label, func(t *testing.T) {
				enabled := qualSP225ShardNode(t, true, resolved())
				start, err := enabled.store.RootHash()
				require.NoError(t, err)
				before := qualSP268Record(t, enabled.store, enabled.sender, regulatedKeys...)

				output, err := enabled.hook.ProcessBuiltInFunction(qualSP268ShardCall(enabled, caller(enabled), name, qualSP225Regulated))
				require.ErrorIs(t, err, drwa.ErrRegulatedTokenOperation)
				require.NotErrorIs(t, err, vm.ErrDRWAExecution, "owner rule 77 A")
				require.EqualError(t, err, drwa.ErrRegulatedTokenOperation.Error()+": "+name)
				require.Nil(t, output)
				require.Zero(t, enabled.store.JournalLen(), "nothing loaded for writing, nothing written")
				root, err := enabled.store.Commit()
				require.NoError(t, err)
				require.Equal(t, start, root)
				require.Equal(t, before, qualSP268Record(t, enabled.store, enabled.sender, regulatedKeys...))

				// The node without DRWA, same pre-state, same call.
				native := qualSP225ShardNode(t, false, nil)
				nativeOutput, nativeErr := native.hook.ProcessBuiltInFunction(qualSP268ShardCall(native, caller(native), name, qualSP225Regulated))
				if nativeErr == nil && nativeOutput != nil && nativeOutput.ReturnCode == vmcommon.Ok {
					nativeApplies++
				}

				// The ordinary twin: identical to the node without DRWA.
				enabled, native = qualSP225ShardNode(t, true, resolved()), qualSP225ShardNode(t, false, nil)
				expected, expectedErr := native.hook.ProcessBuiltInFunction(qualSP268ShardCall(native, caller(native), name, qualSP225Ordinary))
				actual, actualErr := enabled.hook.ProcessBuiltInFunction(qualSP268ShardCall(enabled, caller(enabled), name, qualSP225Ordinary))
				require.Equal(t, expectedErr, actualErr)
				require.Equal(t, expected, actual)
				require.Positive(t, enabled.source.asked, "the ordinary call was classified")
				nativeRoot, err := native.store.Commit()
				require.NoError(t, err)
				enabledRoot, err := enabled.store.Commit()
				require.NoError(t, err)
				require.Equal(t, nativeRoot, enabledRoot)
			})
		}
	}
	t.Logf("SP2-68 shard: %d built-ins x %d callers refused; the node without DRWA applies %d of the same regulated calls", len(names), len(callers), nativeApplies)
	require.Positive(t, nativeApplies, "some refusals are DRWA's alone")
}

// P17/RAW: the configured native metadata crawler is not a privileged DRWA
// bypass. Each call is refused for the regulated identifier before metadata
// state changes, while the ordinary twin remains byte-for-byte the call made
// on a node without DRWA.
func TestQualSP268InstalledShardCrawlerCannotBypassAdmission(t *testing.T) {
	resolved := func() *qualSP225RegistrySource {
		return &qualSP225RegistrySource{regulated: map[string]bool{qualSP225Regulated: true}}
	}
	marshaller := &marshal.GogoProtoMarshalizer{}
	metadata, err := marshaller.Marshal(&esdt.MetaData{Nonce: 1, Name: []byte("crawler metadata")})
	require.NoError(t, err)
	crawler := bytes.Repeat([]byte{9}, 32) // qualSP225BuiltIns ConfigAddress

	arguments := map[string]func(string) [][]byte{
		vmcommon.ESDTAddMetadata: func(token string) [][]byte {
			return [][]byte{[]byte(token), {1}, metadata}
		},
		vmcommon.ESDTDeleteMetadata: func(token string) [][]byte {
			return [][]byte{[]byte(token), {1}, {1}, {1}}
		},
	}
	call := func(n *qualSP225Shard, function, token string) *vmcommon.ContractCallInput {
		input := n.call(function, crawler, arguments[function](token)...)
		input.CallerAddr = bytes.Clone(crawler)
		return input
	}
	prepareCrawler := func(t *testing.T, n *qualSP225Shard) []byte {
		t.Helper()
		account, loadErr := n.store.LoadAccount(crawler)
		require.NoError(t, loadErr)
		require.NoError(t, n.store.SaveAccount(account))
		root, commitErr := n.store.Commit()
		require.NoError(t, commitErr)
		return root
	}
	seed := func(t *testing.T, n *qualSP225Shard, token string) []byte {
		t.Helper()
		prepareCrawler(t, n)
		output, callErr := n.hook.ProcessBuiltInFunction(call(n, vmcommon.ESDTAddMetadata, token))
		require.NoError(t, callErr)
		require.Equal(t, vmcommon.Ok, output.ReturnCode)
		root, commitErr := n.store.Commit()
		require.NoError(t, commitErr)
		return root
	}

	for _, function := range []string{vmcommon.ESDTAddMetadata, vmcommon.ESDTDeleteMetadata} {
		t.Run(function, func(t *testing.T) {
			enabled := qualSP225ShardNode(t, true, resolved())
			prepareCrawler(t, enabled)
			start, rootErr := enabled.store.RootHash()
			require.NoError(t, rootErr)
			output, callErr := enabled.hook.ProcessBuiltInFunction(call(enabled, function, qualSP225Regulated))
			require.ErrorIs(t, callErr, drwa.ErrRegulatedTokenOperation)
			require.Nil(t, output)
			require.Zero(t, enabled.store.JournalLen())
			root, commitErr := enabled.store.Commit()
			require.NoError(t, commitErr)
			require.Equal(t, start, root)

			native := qualSP225ShardNode(t, false, nil)
			if function == vmcommon.ESDTDeleteMetadata {
				seed(t, native, qualSP225Regulated)
			} else {
				prepareCrawler(t, native)
			}
			output, callErr = native.hook.ProcessBuiltInFunction(call(native, function, qualSP225Regulated))
			require.NoError(t, callErr, "the configured crawler's native control executes")
			require.Equal(t, vmcommon.Ok, output.ReturnCode)
			require.Positive(t, native.store.JournalLen())

			enabled, native = qualSP225ShardNode(t, true, resolved()), qualSP225ShardNode(t, false, nil)
			if function == vmcommon.ESDTDeleteMetadata {
				require.Equal(t, seed(t, native, qualSP225Ordinary), seed(t, enabled, qualSP225Ordinary), "ordinary seed state")
			} else {
				require.Equal(t, prepareCrawler(t, native), prepareCrawler(t, enabled), "ordinary crawler-account state")
			}
			expected, expectedErr := native.hook.ProcessBuiltInFunction(call(native, function, qualSP225Ordinary))
			actual, actualErr := enabled.hook.ProcessBuiltInFunction(call(enabled, function, qualSP225Ordinary))
			require.Equal(t, expectedErr, actualErr)
			require.Equal(t, expected, actual)
			nativeRoot, commitErr := native.store.Commit()
			require.NoError(t, commitErr)
			enabledRoot, commitErr := enabled.store.Commit()
			require.NoError(t, commitErr)
			require.Equal(t, nativeRoot, enabledRoot)
		})
	}

	t.Run("delete_then_add", func(t *testing.T) {
		sequence := []string{vmcommon.ESDTDeleteMetadata, vmcommon.ESDTAddMetadata}
		enabled := qualSP225ShardNode(t, true, resolved())
		start, rootErr := enabled.store.RootHash()
		require.NoError(t, rootErr)
		for _, function := range sequence {
			output, callErr := enabled.hook.ProcessBuiltInFunction(call(enabled, function, qualSP225Regulated))
			require.ErrorIs(t, callErr, drwa.ErrRegulatedTokenOperation)
			require.Nil(t, output)
			require.Zero(t, enabled.store.JournalLen())
		}
		root, commitErr := enabled.store.Commit()
		require.NoError(t, commitErr)
		require.Equal(t, start, root)

		enabled, native := qualSP225ShardNode(t, true, resolved()), qualSP225ShardNode(t, false, nil)
		require.Equal(t, prepareCrawler(t, native), prepareCrawler(t, enabled), "ordinary crawler-account state")
		for _, function := range sequence {
			expected, expectedErr := native.hook.ProcessBuiltInFunction(call(native, function, qualSP225Ordinary))
			actual, actualErr := enabled.hook.ProcessBuiltInFunction(call(enabled, function, qualSP225Ordinary))
			require.Equal(t, expectedErr, actualErr)
			require.Equal(t, expected, actual)
		}
		nativeRoot, commitErr := native.store.Commit()
		require.NoError(t, commitErr)
		enabledRoot, commitErr := enabled.store.Commit()
		require.NoError(t, commitErr)
		require.Equal(t, nativeRoot, enabledRoot)
	})
}

// T08/RAW: the native global ESDTBurn and the local supply built-ins with
// zero, empty, oversized, over-long and missing quantities, extra arguments
// and the identifier in other byte forms. Every form naming the regulated
// identifier is refused as a regulated operation with nothing written; forms
// that name no registered identifier keep the native outcome exactly.
func TestQualSP268InstalledShardSupplyMalformedVariants(t *testing.T) {
	resolved := func() *qualSP225RegistrySource {
		return &qualSP225RegistrySource{regulated: map[string]bool{qualSP225Regulated: true}}
	}
	quantities := map[string][][]byte{
		"zero":              {{0}},
		"empty":             {{}},
		"over_balance":      {big.NewInt(1000).Bytes()},
		"thirty_three_byte": {bytes.Repeat([]byte{0xff}, 33)},
		"missing":           nil,
		"extra_arguments":   {big.NewInt(10).Bytes(), []byte("extra"), []byte("extra")},
	}
	identifiers := map[string]struct {
		form      func(token string) []byte
		regulated bool
	}{
		"exact":          {func(token string) []byte { return []byte(token) }, true},
		"lower_case":     {func(token string) []byte { return bytes.ToLower([]byte(token)) }, false},
		"longer_suffix":  {func(token string) []byte { return append([]byte(token), 'a') }, false},
		"ticker_only":    {func(token string) []byte { return []byte(token[:bytes.IndexByte([]byte(token), '-')]) }, false},
		"trailing_nonce": {func(token string) []byte { return append([]byte(token), 0, 1) }, false},
	}
	for _, function := range []string{core.BuiltInFunctionESDTBurn, core.BuiltInFunctionESDTLocalBurn, core.BuiltInFunctionESDTLocalMint, core.BuiltInFunctionESDTNFTBurn} {
		for quantityLabel, quantity := range quantities {
			for identifierLabel, identifier := range identifiers {
				label := function + "/" + quantityLabel + "/" + identifierLabel
				t.Run(label, func(t *testing.T) {
					call := func(n *qualSP225Shard, token string) *vmcommon.ContractCallInput {
						arguments := [][]byte{identifier.form(token)}
						if function == core.BuiltInFunctionESDTNFTBurn {
							arguments = append(arguments, []byte{1})
						}
						return n.call(function, n.sender, append(arguments, quantity...)...)
					}
					enabled := qualSP225ShardNode(t, true, resolved())
					start, err := enabled.store.RootHash()
					require.NoError(t, err)
					output, err := enabled.hook.ProcessBuiltInFunction(call(enabled, qualSP225Regulated))
					require.NotErrorIs(t, err, vm.ErrDRWAExecution, "owner rule 77 A")
					if identifier.regulated {
						require.ErrorIs(t, err, drwa.ErrRegulatedTokenOperation)
						require.Nil(t, output)
						require.Zero(t, enabled.store.JournalLen())
						root, commitErr := enabled.store.Commit()
						require.NoError(t, commitErr)
						require.Equal(t, start, root)
						require.EqualValues(t, 100, enabled.balance(t, enabled.sender, qualSP225Regulated))
						return
					}
					// Not the registered identifier: the native node's outcome.
					require.NotErrorIs(t, err, drwa.ErrRegulatedTokenOperation)
					native := qualSP225ShardNode(t, false, nil)
					expected, expectedErr := native.hook.ProcessBuiltInFunction(call(native, qualSP225Regulated))
					require.Equal(t, expectedErr, err)
					require.Equal(t, expected, output)
					nativeRoot, commitErr := native.store.Commit()
					require.NoError(t, commitErr)
					enabledRoot, commitErr := enabled.store.Commit()
					require.NoError(t, commitErr)
					require.Equal(t, nativeRoot, enabledRoot)
				})
			}
		}
	}
}

type qualSP268UnclassifiedBuiltin struct{ vmcommon.BuiltinFunction }

// Runtime unclassified-entry sentinel. A built-in installed in the node's
// container that the admission's route inventory does not know is refused as
// a node-level DRWA execution error before any effect: an unreviewed endpoint
// cannot run. It is node configuration, not transaction content: a
// transaction naming a function that is not in the container gets the
// native lookup error, never the fatal class.
func TestQualSP268InstalledShardUnclassifiedBuiltinFailsClosed(t *testing.T) {
	n := qualSP225ShardNode(t, true, &qualSP225RegistrySource{regulated: map[string]bool{qualSP225Regulated: true}})
	container := n.hook.GetBuiltinFunctionsContainer()
	transfer, err := container.Get(core.BuiltInFunctionESDTLocalMint)
	require.NoError(t, err)
	require.NoError(t, container.Add("P17UnclassifiedTestEndpoint", &qualSP268UnclassifiedBuiltin{transfer}))

	for _, token := range []string{qualSP225Ordinary, qualSP225Regulated} {
		output, err := n.hook.ProcessBuiltInFunction(n.call("P17UnclassifiedTestEndpoint", n.sender, []byte(token), big.NewInt(10).Bytes()))
		require.ErrorIs(t, err, vm.ErrDRWAExecution, token)
		require.ErrorContains(t, err, "DRWA native operation refused")
		require.Nil(t, output)
		require.Zero(t, n.store.JournalLen())
		require.EqualValues(t, 100, n.balance(t, n.sender, token))
	}

	native := qualSP225ShardNode(t, false, nil)
	for _, node := range []*qualSP225Shard{n, native} {
		_, err = node.hook.ProcessBuiltInFunction(node.call("P17NotInTheContainer", node.sender, []byte(qualSP225Regulated)))
		require.Error(t, err)
		require.NotErrorIs(t, err, vm.ErrDRWAExecution, "transaction content never reaches the fatal class")
	}
	_, enabledErr := n.hook.ProcessBuiltInFunction(n.call("P17NotInTheContainer", n.sender, []byte(qualSP225Regulated)))
	_, nativeErr := native.hook.ProcessBuiltInFunction(native.call("P17NotInTheContainer", native.sender, []byte(qualSP225Regulated)))
	require.Equal(t, nativeErr, enabledErr)
}
