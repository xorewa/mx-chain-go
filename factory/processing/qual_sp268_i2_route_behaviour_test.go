package processing

import (
	"bytes"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-68 finding I2: behavioural receipts for the P17 reachability rows whose
// recorded outcome is native equivalence (builtin_factory and
// system_sc_dispatch OUT_OF_SCOPE / READ_ONLY) and for the two metachain
// transaction-type routes the existing receipts do not execute
// (tx_type_routes metaProcess BuiltInFunctionCall and SCDeployment). Each case
// presents the regulated token where the operation takes one, runs the exact
// route on the DRWA-enforced node and on the node without DRWA, and requires
// the same outcome and the same committed state, never vm.ErrDRWAExecution
// (owner rule 77 A).

// builtin_factory OUT_OF_SCOPE: the account-only built-ins, through the
// installed shard hook (BlockChainHookImpl.ProcessBuiltInFunction).
var qualSP268I2AccountBuiltins = []struct {
	name      string
	arguments func(n *qualSP225Shard, token string) [][]byte
}{
	{core.BuiltInFunctionChangeOwnerAddress, func(n *qualSP225Shard, _ string) [][]byte { return [][]byte{n.another} }},
	{core.BuiltInFunctionClaimDeveloperRewards, func(*qualSP225Shard, string) [][]byte { return nil }},
	{core.BuiltInFunctionGuardAccount, func(*qualSP225Shard, string) [][]byte { return nil }},
	{core.BuiltInFunctionMigrateDataTrie, func(*qualSP225Shard, string) [][]byte { return nil }},
	{core.BuiltInFunctionSaveKeyValue, func(_ *qualSP225Shard, token string) [][]byte {
		return [][]byte{qualSP225TokenKey(token), []byte("overwrite")}
	}},
	{core.BuiltInFunctionSetGuardian, func(n *qualSP225Shard, token string) [][]byte { return [][]byte{n.another, []byte(token)} }},
	{core.BuiltInFunctionSetUserName, func(_ *qualSP225Shard, token string) [][]byte { return [][]byte{[]byte(token)} }},
	{core.BuiltInFunctionUnGuardAccount, func(*qualSP225Shard, string) [][]byte { return nil }},
	{"DeleteUserName", func(*qualSP225Shard, string) [][]byte { return nil }},
}

func TestQualSP268I2ShardAccountBuiltinsKeepNativeOutcome(t *testing.T) {
	resolved := func() *qualSP225RegistrySource {
		return &qualSP225RegistrySource{regulated: map[string]bool{qualSP225Regulated: true}}
	}
	probe := qualSP225ShardNode(t, true, resolved())
	container := probe.hook.GetBuiltinFunctionsContainer()
	regulatedKeys := [][]byte{qualSP225TokenKey(qualSP225Regulated),
		[]byte(core.ProtectedKeyPrefix + core.ESDTRoleIdentifier + core.ESDTKeyIdentifier + qualSP225Regulated)}
	recipients := map[string]func(n *qualSP225Shard) []byte{
		"to_self":  func(n *qualSP225Shard) []byte { return n.sender },
		"to_other": func(n *qualSP225Shard) []byte { return n.another },
	}
	for _, builtin := range qualSP268I2AccountBuiltins {
		_, err := container.Get(builtin.name)
		require.NoError(t, err, "%s is loaded on the shard", builtin.name)
		for label, recipient := range recipients {
			builtin, recipient := builtin, recipient
			t.Run(builtin.name+"/"+label, func(t *testing.T) {
				enabled, native := qualSP225ShardNode(t, true, resolved()), qualSP225ShardNode(t, false, nil)
				before := qualSP268Record(t, enabled.store, enabled.sender, regulatedKeys...)
				require.NotEmpty(t, before[0], "the sender holds the regulated token")
				call := func(n *qualSP225Shard) *vmcommon.ContractCallInput {
					return n.call(builtin.name, recipient(n), builtin.arguments(n, qualSP225Regulated)...)
				}
				expected, expectedErr := native.hook.ProcessBuiltInFunction(call(native))
				actual, actualErr := enabled.hook.ProcessBuiltInFunction(call(enabled))
				require.False(t, errors.Is(actualErr, vm.ErrDRWAExecution), "owner rule 77 A")
				require.Equal(t, expectedErr, actualErr, "the native outcome")
				require.Equal(t, expected, actual, "the native output")
				nativeRoot, err := native.store.Commit()
				require.NoError(t, err)
				enabledRoot, err := enabled.store.Commit()
				require.NoError(t, err)
				require.Equal(t, nativeRoot, enabledRoot, "the native committed state")
				require.Equal(t, before, qualSP268Record(t, enabled.store, enabled.sender, regulatedKeys...),
					"the regulated token record is unchanged")
			})
		}
	}
}

// system_sc_dispatch OUT_OF_SCOPE and READ_ONLY: each named ESDT System-SC
// function as a metachain transaction (metaTxProcessor -> SCInvoking ->
// system VM -> (*esdt).Execute), naming the regulated token where the function
// takes one. The enforced node commits exactly what the node without DRWA
// commits, and the regulated token record is unchanged on both.
func qualSP268I2MetaNativeCases(regulated string) map[string]func() *vmcommon.ContractCallInput {
	issue := func(function string, arguments ...[]byte) func() *vmcommon.ContractCallInput {
		return func() *vmcommon.ContractCallInput {
			input := qualSP225ESDTCall(function, arguments...)
			input.CallValue = big.NewInt(1000)
			return input
		}
	}
	ticker := []byte(regulated[:strings.IndexByte(regulated, '-')])
	plain := func(function string, arguments ...[]byte) func() *vmcommon.ContractCallInput {
		return func() *vmcommon.ContractCallInput { return qualSP225ESDTCall(function, arguments...) }
	}
	return map[string]func() *vmcommon.ContractCallInput{
		// OUT_OF_SCOPE: new-token registration, contract configuration and init.
		"issue":                         issue("issue", []byte("RegulatedTwin"), ticker, big.NewInt(1000).Bytes(), []byte{2}),
		"issueNonFungible":              issue("issueNonFungible", []byte("RegulatedTwin"), ticker),
		"issueSemiFungible":             issue("issueSemiFungible", []byte("RegulatedTwin"), ticker),
		"registerMetaESDT":              issue("registerMetaESDT", []byte("RegulatedTwin"), ticker, []byte{2}),
		"registerAndSetAllRoles":        issue("registerAndSetAllRoles", []byte("RegulatedTwin"), ticker, []byte("FNG"), []byte{2}),
		"registerAndSetAllRolesDynamic": issue("registerAndSetAllRolesDynamic", []byte("RegulatedTwin"), ticker, []byte("SFT")),
		"registerDynamic":               issue("registerDynamic", []byte("RegulatedTwin"), ticker, []byte("NFT")),
		"claim":                         plain("claim"),
		"configChange":                  plain("configChange", []byte(regulated), big.NewInt(1).Bytes(), big.NewInt(1).Bytes(), big.NewInt(1).Bytes()),
		core.SCDeployInitFunctionName:   plain(core.SCDeployInitFunctionName, []byte(regulated)),
		// READ_ONLY.
		"getTokenProperties":      plain("getTokenProperties", []byte(regulated)),
		"getSpecialRoles":         plain("getSpecialRoles", []byte(regulated)),
		"getAllAddressesAndRoles": plain("getAllAddressesAndRoles", bytes.Repeat([]byte{2}, 32)),
		"getContractConfig":       plain("getContractConfig"),
	}
}

func TestQualSP268I2MetaOutOfScopeAndReadOnlyKeepNativeOutcome(t *testing.T) {
	readOnly := map[string]bool{"getTokenProperties": true, "getSpecialRoles": true, "getAllAddressesAndRoles": true, "getContractConfig": true}
	for _, family := range []string{"F", "S"} {
		regulated := qualSP268MetaToken(true, family)
		cases := qualSP268I2MetaNativeCases(regulated)
		require.Len(t, cases, 14, "ten OUT_OF_SCOPE and four READ_ONLY system_sc_dispatch rows")
		accepted := 0
		for name, call := range cases {
			name, call := name, call
			t.Run(family+"/"+name, func(t *testing.T) {
				enabled := qualLanetP43MetaNodeOver(t, true, qualSP268MetaStore(t))
				native := qualLanetP43MetaNodeOver(t, false, qualSP268MetaStore(t))
				require.NoError(t, enabled.owner.BeginExecution())
				start, err := enabled.user.RootHash()
				require.NoError(t, err)
				before := qualSP268MetaRecord(t, enabled, regulated)
				require.NotEmpty(t, before)

				actual := qualSP268RunMeta(t, enabled, call())
				expected := qualSP268RunMeta(t, native, call())
				require.False(t, errors.Is(actual.err, vm.ErrDRWAExecution), "owner rule 77 A")
				require.Equal(t, expected.err, actual.err, name)
				require.Equal(t, expected.code, actual.code, "%s: the native outcome", name)
				require.Equal(t, expected.root, actual.root, "%s: the native committed state", name)
				require.Equal(t, expected.results, actual.results, "%s: the native results", name)
				require.Equal(t, before, qualSP268MetaRecord(t, enabled, regulated), "%s: the regulated record is unchanged", name)
				require.Equal(t, before, qualSP268MetaRecord(t, native, regulated), name)
				if readOnly[name] {
					require.Equal(t, start, actual.root, "%s: a read commits nothing", name)
				}
				if actual.code == vmcommon.Ok {
					accepted++
				}
			})
		}
		require.Positive(t, accepted, "some native operations are admitted, not refused")
	}
}

// tx_type_routes metaProcess BuiltInFunctionCall and SCDeployment: a built-in
// naming the regulated token, and a deployment, as metachain transactions.
// Neither moves the regulated token record; the enforced node commits the
// native outcome.
func TestQualSP268I2MetaBuiltInCallAndDeploymentRoutes(t *testing.T) {
	regulated := qualSP268MetaToken(true, "F")
	user := bytes.Repeat([]byte{1}, 32)
	cases := map[string]func() *vmcommon.ContractCallInput{
		"BuiltInFunctionCall/ESDTTransfer": func() *vmcommon.ContractCallInput {
			input := qualSP225ESDTCall(core.BuiltInFunctionESDTTransfer, []byte(regulated), big.NewInt(10).Bytes())
			input.CallerAddr = bytes.Clone(user)
			return input
		},
		"SCDeployment": func() *vmcommon.ContractCallInput {
			input := qualSP225ESDTCall("0061736d01000000", []byte{5, 0}, []byte{5, 6}, []byte(regulated))
			input.CallerAddr, input.RecipientAddr = bytes.Clone(user), make([]byte, 32)
			return input
		},
	}
	for name, call := range cases {
		name, call := name, call
		t.Run(name, func(t *testing.T) {
			enabled := qualLanetP43MetaNodeOver(t, true, qualSP268MetaStore(t))
			native := qualLanetP43MetaNodeOver(t, false, qualSP268MetaStore(t))
			require.NoError(t, enabled.owner.BeginExecution())
			before := qualSP268MetaRecord(t, enabled, regulated)

			actual := qualSP268RunMeta(t, enabled, call())
			expected := qualSP268RunMeta(t, native, call())
			t.Logf("%s: enforced code=%v err=%v; native code=%v err=%v", name, actual.code, actual.err, expected.code, expected.err)
			require.False(t, errors.Is(actual.err, vm.ErrDRWAExecution), "owner rule 77 A")
			require.NotEqual(t, vmcommon.Ok, actual.code, "%s: nothing is admitted on the metachain", name)
			require.Equal(t, expected.err, actual.err, name)
			require.Equal(t, expected.code, actual.code, name)
			require.Equal(t, expected.root, actual.root, "%s: the native committed state", name)
			require.Equal(t, before, qualSP268MetaRecord(t, enabled, regulated), "%s: the regulated record is unchanged", name)
		})
	}
}

// drwa_named_builtins PROTECTED_SELF_AUTH: the six self-authenticating DRWA
// built-ins carry no public identifier. Called on the installed shard hook by
// a user account or a contract of the shard, naming the registered token,
// each is refused as an ordinary error and the committed state is unchanged.
func TestQualSP268I2NamedDRWABuiltinsRefusePublicCalls(t *testing.T) {
	n := qualSP238SShardNode(t, true, qualSP238SAuthorityBounds)
	require.NoError(t, n.handler.BeginExecution())
	token := []byte(qualSP222Fresh)
	delta := qualSP237Seal(token, make([]byte, 8), make([]byte, 8))
	delta.Function = drwa.RegistryDeltaFunctionName
	_, err := n.hook.ProcessBuiltInFunction(delta)
	require.NoError(t, err, "the authenticated delta registers the token")
	_, err = n.store.Commit()
	require.NoError(t, err)
	require.NoError(t, n.handler.Committed())
	_, end, err := qualSP224Evaluate(t, n.hook, qualSP224Header(0, 12, 440, 1234567))
	require.NoError(t, err)
	defer end()
	require.NoError(t, n.pcf.bindDRWASetupShardTime(n.hook, n.store))

	contract := append(make([]byte, 8), append([]byte{5, 0}, bytes.Repeat([]byte{3}, 22)...)...)
	callers := map[string][]byte{"user": n.sender, "contract": contract}
	contents := map[string][][]byte{"token": {token}, "token_value": {token, big.NewInt(10).Bytes()}, "none": nil}
	for _, name := range []string{drwa.ActivationStateFunctionName, drwa.AdminEffectFunctionName, drwa.BootstrapStateFunctionName,
		drwa.LifecycleSealFunctionName, drwa.RegistryDeltaFunctionName, drwa.SetupPhaseFunctionName} {
		_, err = n.builtIns.Get(name)
		require.NoError(t, err, "%s is loaded on the shard", name)
		for callerLabel, caller := range callers {
			for contentLabel, arguments := range contents {
				label := name + "/" + callerLabel + "/" + contentLabel
				root, rootErr := n.store.RootHash()
				require.NoError(t, rootErr)
				input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(caller), CallValue: big.NewInt(0),
					GasProvided: 100000000, Arguments: arguments, CurrentTxHash: []byte("sp268-i2")}, RecipientAddr: bytes.Clone(caller), Function: name}
				output, callErr := n.hook.ProcessBuiltInFunction(input)
				require.Error(t, callErr, "%s: a public call is refused", label)
				require.False(t, errors.Is(callErr, vm.ErrDRWAExecution), "%s: owner rule 77 A", label)
				require.Nil(t, output, label)
				after, commitErr := n.store.Commit()
				require.NoError(t, commitErr)
				require.Equal(t, root, after, "%s: nothing committed", label)
			}
		}
	}
}

// system_sc_dispatch DENY on the metachain transaction route: the refusal of
// each public mutation naming the regulated token is DRWA's own (the signalError log of the
// failed transaction carries the DRWA denial), with the record and the
// committed state unchanged, for both token families.
func TestQualSP268I2MetaPublicMutationTransactionDenialIsDRWAs(t *testing.T) {
	for _, family := range []string{"F", "S"} {
		regulated := qualSP268MetaToken(true, family)
		for _, function := range qualSP225PublicMutations {
			function := function
			t.Run(family+"/"+function, func(t *testing.T) {
				enabled := qualLanetP43MetaNodeOver(t, true, qualSP268MetaStore(t))
				require.NoError(t, enabled.owner.BeginExecution())
				start, err := enabled.user.RootHash()
				require.NoError(t, err)
				before := qualSP268MetaRecord(t, enabled, regulated)
				process, recorder := qualLanetP43MetaTxs(t, enabled)
				code, err := process(qualLanetP43TxOf(qualSP225PublicCall(function, regulated), 0))
				require.NoError(t, err, "owner rule 77 A: an ordinary failed transaction")
				require.Equal(t, vmcommon.UserError, code)
				denied := 0
				for _, entry := range recorder.logs {
					if string(entry.Identifier) == "signalError" && len(entry.Topics) == 2 && string(entry.Topics[1]) == qualSP225Denied {
						denied++
					}
				}
				require.Equal(t, 1, denied, "the failed transaction logs the DRWA denial")
				root, err := enabled.user.Commit()
				require.NoError(t, err)
				require.Equal(t, start, root)
				require.Equal(t, before, qualSP268MetaRecord(t, enabled, regulated))
			})
		}
	}
}
