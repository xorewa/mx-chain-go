package processing

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Account-only native operations must remain ordinary even when a token
// registry has not been supplied. The real installed hook owns the write.
func TestQualRev17SP225InstalledOrdinaryAccountWrite(t *testing.T) {
	source := &qualSP225RegistrySource{err: errors.New("ordinary fixture has no token registry read")}
	enabled := qualSP225ShardNode(t, true, source)
	native := qualSP225ShardNode(t, false, nil)
	key := []byte("ordinary-display-preference")
	start, err := native.store.RootHash()
	require.NoError(t, err)
	enabledStart, err := enabled.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, start, enabledStart)
	for _, value := range [][]byte{[]byte("compact"), []byte("detailed")} {
		expected, nativeErr := native.hook.ProcessBuiltInFunction(native.call(core.BuiltInFunctionSaveKeyValue, native.sender, key, value))
		actual, enabledErr := enabled.hook.ProcessBuiltInFunction(enabled.call(core.BuiltInFunctionSaveKeyValue, enabled.sender, key, value))
		require.NoError(t, nativeErr)
		require.NoError(t, enabledErr)
		require.NotNil(t, expected)
		require.Equal(t, vmcommon.Ok, expected.ReturnCode)
		require.Equal(t, expected, actual)
		for _, node := range []*qualSP225Shard{native, enabled} {
			account, readErr := node.store.GetExistingAccount(node.sender)
			require.NoError(t, readErr)
			stored, _, readErr := account.(state.UserAccountHandler).RetrieveValue(key)
			require.NoError(t, readErr)
			require.Equal(t, value, stored)
		}
		expectedRoot, commitErr := native.store.Commit()
		require.NoError(t, commitErr)
		actualRoot, commitErr := enabled.store.Commit()
		require.NoError(t, commitErr)
		require.Equal(t, expectedRoot, actualRoot)
		require.NotEqual(t, start, actualRoot)
		start = actualRoot
	}
	require.Zero(t, source.asked)
}

// Exercise the installed native non-fungible-family route with a fresh ordinary
// identifier, using the same test-only role setup on both real account stores.
func TestQualRev17SP225InstalledOrdinarySFTLifecycle(t *testing.T) {
	source := &qualSP225RegistrySource{}
	enabled := qualSP225ShardNode(t, true, source)
	native := qualSP225ShardNode(t, false, nil)
	token := []byte("ARTWORK-abcdef")
	for _, node := range []*qualSP225Shard{native, enabled} {
		qualRev17SP225MetachainGeometry(node)
		account, err := node.store.LoadAccount(node.sender)
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&esdt.ESDTRoles{Roles: [][]byte{
			[]byte(core.ESDTRoleNFTCreate), []byte(core.ESDTRoleNFTAddQuantity), []byte(core.ESDTRoleNFTBurn),
		}})
		require.NoError(t, err)
		roleKey := []byte(core.ProtectedKeyPrefix + core.ESDTRoleIdentifier + core.ESDTKeyIdentifier + string(token))
		require.NoError(t, user.SaveKeyValue(roleKey, raw))
		require.NoError(t, node.store.SaveAccount(user))
		_, err = node.store.Commit()
		require.NoError(t, err)
	}
	start, err := native.store.RootHash()
	require.NoError(t, err)
	enabledStart, err := enabled.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, start, enabledStart)
	run := func(input func(*qualSP225Shard) *vmcommon.ContractCallInput) *vmcommon.VMOutput {
		t.Helper()
		asked := source.asked
		expected, nativeErr := native.hook.ProcessBuiltInFunction(input(native))
		actual, enabledErr := enabled.hook.ProcessBuiltInFunction(input(enabled))
		require.Greater(t, source.asked, asked, "each token-bearing route reached the installed classifier")
		require.NoError(t, nativeErr)
		require.NoError(t, enabledErr)
		require.NotNil(t, expected)
		require.Equal(t, vmcommon.Ok, expected.ReturnCode)
		require.Equal(t, expected, actual)
		expectedRoot, commitErr := native.store.Commit()
		require.NoError(t, commitErr)
		actualRoot, commitErr := enabled.store.Commit()
		require.NoError(t, commitErr)
		require.Equal(t, expectedRoot, actualRoot)
		require.NotEqual(t, start, actualRoot)
		start = actualRoot
		return actual
	}
	run(func(node *qualSP225Shard) *vmcommon.ContractCallInput {
		input := node.call(core.ESDTSetTokenType, core.SystemAccountAddress, token, []byte(core.SemiFungibleESDT))
		input.CallerAddr = bytes.Clone(core.ESDTSCAddress)
		return input
	})
	created := run(func(node *qualSP225Shard) *vmcommon.ContractCallInput {
		return node.call(core.BuiltInFunctionESDTNFTCreate, node.sender,
			token, []byte{2}, []byte("ordinary art"), []byte{}, []byte("hash"), []byte("attributes"), []byte("uri"))
	})
	require.Equal(t, [][]byte{{1}}, created.ReturnData)
	for _, op := range []struct {
		name   string
		amount byte
	}{
		{core.BuiltInFunctionESDTNFTAddQuantity, 3},
		{core.BuiltInFunctionESDTNFTBurn, 1},
	} {
		run(func(node *qualSP225Shard) *vmcommon.ContractCallInput {
			return node.call(op.name, node.sender, token, []byte{1}, []byte{op.amount})
		})
	}
	for _, node := range []*qualSP225Shard{native, enabled} {
		account, readErr := node.store.GetExistingAccount(node.sender)
		require.NoError(t, readErr)
		nftKey := append(qualSP225TokenKey(string(token)), byte(1))
		raw, _, readErr := account.(state.UserAccountHandler).RetrieveValue(nftKey)
		require.NoError(t, readErr)
		balance := &esdt.ESDigitalToken{}
		require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(balance, raw))
		require.EqualValues(t, 4, balance.Value.Int64())
	}
}

// The installed fixture treats every address as local by default. Give the
// ordinary ESDT system-contract messages their actual metachain endpoint.
func qualRev17SP225MetachainGeometry(node *qualSP225Shard) {
	coordinator := node.pcf.bootstrapComponents.ShardCoordinator().(*testscommon.ShardsCoordinatorMock)
	coordinator.ComputeIdCalled = func(address []byte) uint32 {
		if bytes.Equal(address, core.ESDTSCAddress) {
			return core.MetachainShardId
		}
		return coordinator.SelfId()
	}
}

// The global ESDTBurn builtin has a different native result from local burn.
// Compare the ordinary raw route and native zero/short input handling without
// supplying a regulated identifier or changing any native validation rule.
func TestQualRev17SP225InstalledOrdinaryBurnNativeShapes(t *testing.T) {
	token := []byte(qualSP225Ordinary)
	for _, tc := range []struct {
		name    string
		args    [][]byte
		wantErr error
	}{
		{"positive", [][]byte{token, {10}}, nil},
		{"zero", [][]byte{token, {0}}, nativeBuiltins.ErrNegativeValue},
		{"missing amount", [][]byte{token}, nativeBuiltins.ErrInvalidArguments},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := &qualSP225RegistrySource{}
			enabled := qualSP225ShardNode(t, true, source)
			native := qualSP225ShardNode(t, false, nil)
			qualRev17SP225MetachainGeometry(enabled)
			qualRev17SP225MetachainGeometry(native)
			start, err := native.store.RootHash()
			require.NoError(t, err)
			enabledStart, err := enabled.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, start, enabledStart)
			input := func(node *qualSP225Shard) *vmcommon.ContractCallInput {
				args := make([][]byte, len(tc.args))
				for i, arg := range tc.args {
					args[i] = bytes.Clone(arg)
				}
				return node.call(core.BuiltInFunctionESDTBurn, core.ESDTSCAddress, args...)
			}
			expected, nativeErr := native.hook.ProcessBuiltInFunction(input(native))
			actual, enabledErr := enabled.hook.ProcessBuiltInFunction(input(enabled))
			require.Equal(t, nativeErr, enabledErr)
			require.Equal(t, expected, actual)
			expectedRoot, err := native.store.Commit()
			require.NoError(t, err)
			actualRoot, err := enabled.store.Commit()
			require.NoError(t, err)
			require.Equal(t, expectedRoot, actualRoot)
			if tc.wantErr == nil {
				require.NoError(t, nativeErr)
				require.NotNil(t, actual)
				require.Equal(t, vmcommon.Ok, actual.ReturnCode)
				require.Positive(t, source.asked)
				require.NotEqual(t, start, actualRoot)
				require.EqualValues(t, 90, enabled.balance(t, enabled.sender, qualSP225Ordinary))
			} else {
				require.ErrorIs(t, nativeErr, tc.wantErr)
				require.ErrorIs(t, enabledErr, tc.wantErr)
				require.Nil(t, actual)
				require.Equal(t, start, actualRoot)
				require.EqualValues(t, 100, enabled.balance(t, enabled.sender, qualSP225Ordinary))
			}
		})
	}
}
