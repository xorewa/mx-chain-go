package processing

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// The ordinary account preference writer does not need token classification.
// Compare the same ordinary input/result on the installed native and configured
// hooks, including malformed ordinary argument arity and its journal boundary.
func TestQualF1CDispatchOrdinaryAccountPreferenceArity(t *testing.T) {
	source := &qualSP225RegistrySource{}
	enabled := qualSP225ShardNode(t, true, source)
	native := qualSP225ShardNode(t, false, nil)
	key := []byte("ordinary-display-preference")
	read := func(n *qualSP225Shard) []byte {
		t.Helper()
		a, err := n.store.GetExistingAccount(n.sender)
		require.NoError(t, err)
		got, _, err := a.(state.UserAccountHandler).RetrieveValue(key)
		require.NoError(t, err)
		return bytes.Clone(got)
	}
	write := func(value []byte) {
		t.Helper()
		before, err := native.store.RootHash()
		require.NoError(t, err)
		want, err := native.hook.ProcessBuiltInFunction(native.call(core.BuiltInFunctionSaveKeyValue, native.sender, key, value))
		require.NoError(t, err)
		got, err := enabled.hook.ProcessBuiltInFunction(enabled.call(core.BuiltInFunctionSaveKeyValue, enabled.sender, key, value))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, want.ReturnCode)
		require.Equal(t, want, got)
		require.Equal(t, value, read(native))
		require.Equal(t, value, read(enabled))
		require.Equal(t, native.store.JournalLen(), enabled.store.JournalLen())
		nr, err := native.store.Commit()
		require.NoError(t, err)
		er, err := enabled.store.Commit()
		require.NoError(t, err)
		require.Equal(t, nr, er)
		require.NotEqual(t, before, nr)
	}
	write([]byte("compact"))
	for _, n := range []*qualSP225Shard{native, enabled} {
		root, err := n.store.RootHash()
		require.NoError(t, err)
		root = bytes.Clone(root)
		journal := n.store.JournalLen()
		out, err := n.hook.ProcessBuiltInFunction(n.call(core.BuiltInFunctionSaveKeyValue, n.sender, key))
		require.ErrorIs(t, err, nativeBuiltins.ErrInvalidArguments)
		require.Nil(t, out)
		after, err := n.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, n.store.JournalLen())
		require.Equal(t, []byte("compact"), read(n))
	}
	write([]byte("detailed"))
	require.Zero(t, source.asked)
}
