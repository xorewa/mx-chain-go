package processing

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// P17: the public built-in matrix must also run against the persisted registry
// installed by the production shard factory, rather than only a test
// classifier. The registry delta is committed before the restarted node
// classifies any public token call.
func TestQualX64SP268InstalledRegistryDeniesPublicTokenBuiltinsAfterRestart(t *testing.T) {
	first := qualSP222ShardNode(t, true)
	require.NoError(t, first.handler.BeginExecution())
	output, _ := qualSP222Registration(t)
	released := qualSP222Released(t, output, 0)
	require.Len(t, released, 1)
	_, err := first.hook.ProcessBuiltInFunction(released[0])
	require.NoError(t, err)
	_, err = first.store.Commit()
	require.NoError(t, err)
	require.NoError(t, first.handler.Committed())

	restarted := qualSP222ShardNodeOver(t, true, first.store, first.sender, first.another)
	_, realRegistry := restarted.pcf.drwaShardRegistrySource.(*drwa.ShardRegistry)
	require.True(t, realRegistry, "the restarted factory must install the retained registry source")
	require.NoError(t, restarted.handler.BeginExecution())
	member, err := restarted.pcf.drwaShardRegistrySource.ClassifyToken([]byte(qualSP222Fresh))
	require.NoError(t, err)
	require.True(t, member)
	before, err := restarted.store.RootHash()
	require.NoError(t, err)
	// Select the public native set from an ordinary node. The installed DRWA
	// node also has protected endpoints with different, authenticated callers.
	names := qualSP268PublicTokenBuiltins(t, qualSP225ShardNode(t, false, nil))
	require.Len(t, names, 33)
	callers := map[string][]byte{
		"user":       restarted.sender,
		"esdt_sc":    bytes.Clone(core.ESDTSCAddress),
		"other_user": restarted.another,
	}
	for _, name := range names {
		for label, caller := range callers {
			t.Run(name+"/"+label, func(t *testing.T) {
				_, exists := restarted.builtIns.Get(name)
				require.NoError(t, exists, "the public native route remains installed")
				call := qualSP268ShardCall(restarted.qualSP225Shard, caller, name, qualSP222Fresh)
				out, callErr := restarted.hook.ProcessBuiltInFunction(call)
				require.ErrorIs(t, callErr, drwa.ErrRegulatedTokenOperation)
				require.NotErrorIs(t, callErr, vm.ErrDRWAExecution)
				require.Nil(t, out)
				require.Zero(t, restarted.store.JournalLen(), "a denied public route may not write")
				current, rootErr := restarted.store.RootHash()
				require.NoError(t, rootErr)
				require.Equal(t, before, current)
			})
		}
	}
	root, err := restarted.store.Commit()
	require.NoError(t, err)
	require.Equal(t, before, root)
	require.NoError(t, restarted.handler.Committed())

	// A successful ordinary route after the same restart proves that the
	// installed classifier remains selective after the denial matrix.
	require.NoError(t, restarted.handler.BeginExecution())
	beforeBalance := restarted.balance(t, restarted.another, qualSP225Ordinary)
	_, err = restarted.hook.ProcessBuiltInFunction(restarted.routes(qualSP225Ordinary)["transfer"])
	require.NoError(t, err)
	require.Equal(t, beforeBalance+10, restarted.balance(t, restarted.another, qualSP225Ordinary))
}
