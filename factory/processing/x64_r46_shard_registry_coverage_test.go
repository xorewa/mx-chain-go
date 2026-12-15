package processing

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// A failed construction must not publish a classification owner or change the
// shard store. The ordinary node must never reserve the protected name.
func TestX64Round46ShardRegistryConstructionBoundaries(t *testing.T) {
	store := qualSP225ShardStore(t, bytes.Repeat([]byte{1}, 32))
	peer := integrationtests.CreateInMemoryShardAccountsDB()
	root, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()
	assertUntouched := func(p *processComponentsFactory) {
		t.Helper()
		after, readErr := store.RootHash()
		require.NoError(t, readErr)
		require.Equal(t, root, after)
		require.Equal(t, journal, store.JournalLen())
		require.Nil(t, p.drwaShardRegistrySource)
		require.Nil(t, p.drwaAdminEffectDestination)
	}

	t.Run("ordinary node does not install", func(t *testing.T) {
		p := qualSP225Factory(t, 0, false, store, peer)
		handler, installErr := p.installDRWAShardRegistry(store, nil)
		require.NoError(t, installErr)
		require.Nil(t, handler)
		assertUntouched(p)
	})
	t.Run("missing native account refuses", func(t *testing.T) {
		p := qualSP225Factory(t, 0, true, store, peer)
		handler, installErr := p.installDRWAShardRegistry(nil, nil)
		require.ErrorIs(t, installErr, drwa.ErrInvalidRegistryDelta)
		require.Nil(t, handler)
		assertUntouched(p)
	})
	t.Run("metachain has no shard registry", func(t *testing.T) {
		p := qualSP225Factory(t, core.MetachainShardId, true, store, peer)
		handler, installErr := p.installDRWAShardRegistry(store, nil)
		require.ErrorIs(t, installErr, drwa.ErrInvalidRegistryDelta)
		require.Nil(t, handler)
		assertUntouched(p)
	})
	t.Run("protected name already owned", func(t *testing.T) {
		p := qualSP225Factory(t, 0, true, store, peer)
		builtIns := qualSP225BuiltIns(t, p, store).BuiltInFunctionContainer()
		prior, createErr := drwa.NewShardRegistry(store, 0)
		require.NoError(t, createErr)
		require.NoError(t, builtIns.Add(drwa.RegistryDeltaFunctionName, prior.DeltaFunction()))
		handler, installErr := p.installDRWAShardRegistry(store, builtIns)
		require.Error(t, installErr)
		require.Nil(t, handler)
		assertUntouched(p)
	})
	for _, name := range []string{drwa.AdminEffectFunctionName, drwa.LifecycleSealFunctionName,
		drwa.SetupPhaseFunctionName, drwa.NativeInitialSupplyFunctionName} {
		t.Run("installed name collision "+name, func(t *testing.T) {
			p := qualSP225Factory(t, 0, true, store, peer)
			builtIns := qualSP225BuiltIns(t, p, store).BuiltInFunctionContainer()
			prior, createErr := drwa.NewShardRegistry(store, 0)
			require.NoError(t, createErr)
			require.NoError(t, builtIns.Add(name, prior.DeltaFunction()))
			original, getErr := builtIns.Get(name)
			require.NoError(t, getErr)
			handler, installErr := p.installDRWAShardRegistry(store, builtIns)
			require.Error(t, installErr)
			require.Nil(t, handler)
			retained, getErr := builtIns.Get(name)
			require.NoError(t, getErr)
			require.Same(t, original, retained, "a reserved native call cannot be replaced")
			assertUntouched(p)
		})
	}
}
