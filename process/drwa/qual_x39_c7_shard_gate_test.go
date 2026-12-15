package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The real setup owner must propagate a missing native C7 premise from both
// shard consumers, even when its earlier readiness item is still present.
func TestQualX39C7ShardConsumersRefuseMissingNativePremise(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "burn-and-retire")
	n := shards[0]
	owner := n.withSetup()
	token := ceb.body.token
	binding := sp238SReady(t, ceb)
	require.NoError(t, owner.Produce(token, registrationGenesisEpoch, setupReadinessPhase, binding))
	require.NoError(t, owner.VerifySetupReadiness(token, registrationGenesisEpoch))

	rootBefore, journalBefore := n.root(), n.store.JournalLen()
	require.NoError(t, owner.BindC7RootEffectivity(&qualF3RootReader{err: ErrRootEffectivity}))
	require.ErrorIs(t, owner.VerifySetupReadiness(token, registrationGenesisEpoch), ErrNativeC7Binding)
	require.ErrorIs(t, owner.Produce(token, registrationGenesisEpoch, setupReadinessPhase, binding), ErrNativeC7Binding)
	require.Equal(t, rootBefore, n.root())
	require.Equal(t, journalBefore, n.store.JournalLen())
}
