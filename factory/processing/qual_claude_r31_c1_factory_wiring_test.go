package processing

import (
	"crypto/sha256"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

// Round-31 C1 regression tests for the factory wiring of the shard
// active-profile parameters time source. Construction only: no native
// proof, ACK or network is used.

// qualR31C1ShardProfileParamsNode is the classified shard node of
// TestQualF2NativeHolderPolicyFactory with configured active-profile params.
func qualR31C1ShardProfileParamsNode(t *testing.T) *qualSP222Shard {
	t.Helper()
	node := newF2NativeHolderPolicyFactory(t)
	profile, err := os.ReadFile("../../config/testdata/drwa-sp264-synthetic-params.json")
	require.NoError(t, err)
	pin := sha256.Sum256(profile)
	params, err := config.DecodeDRWAProfileParams(profile, pin)
	require.NoError(t, err)
	node.pcf.drwaInitialProgrammeStartup.Minimum.ProfileDigest = pin
	node.pcf.drwaStartupProfileParams = params
	return node
}

// C1-151 (drwaSetup.go:124): the shard setup time binding records the node's
// one header-time source. C1-149 / C1-150 (drwaFinalityImport.go:435): the
// shard importer binds its configured active-profile parameters to that
// shard source, never the metachain holder, and a failed binding refuses
// construction. The bound and unbound cases are the same node with the same
// metachain holder set to a time source over another accounts store (which
// cannot bind); the only difference is whether the shard setup time binding
// was made. A third case keeps the shard time unbound with the metachain
// holder over the node's own accounts store (which could bind).
func TestQualClaudeR31C1ShardProfileParamsUseShardTime(t *testing.T) {
	foreignMeta := func(t *testing.T, node *qualSP222Shard) drwa.HeaderTimeSource {
		other := &qualR50SP264InactiveTime{accounts: &stateMock.AccountsStub{}}
		require.False(t, other.GetAccountsAdapter() == state.AccountsAdapter(node.store))
		return other
	}
	construct := func(t *testing.T, bindShardTime bool, meta func(*testing.T, *qualSP222Shard) drwa.HeaderTimeSource) (*qualSP222Shard, process.DRWAFinalityImportHandler, error) {
		node := qualR31C1ShardProfileParamsNode(t)
		require.Nil(t, node.pcf.drwaShardHeaderTime.source)
		require.Nil(t, node.pcf.drwaMetaHeaderTime.source)
		other := meta(t, node)
		node.pcf.drwaMetaHeaderTime.source = other
		if bindShardTime {
			require.NoError(t, node.pcf.bindDRWASetupShardTime(node.hook, node.store))
			require.NotNil(t, node.pcf.drwaShardHeaderTime.source)
			require.True(t, node.pcf.drwaShardHeaderTime.source == drwa.HeaderTimeSource(node.hook))
			require.True(t, node.pcf.drwaShardHeaderTime.source.GetAccountsAdapter() == state.AccountsAdapter(node.store))
		}
		require.True(t, node.pcf.drwaMetaHeaderTime.source == drwa.HeaderTimeSource(other))
		before, err := node.store.RootHash()
		require.NoError(t, err)
		journal := node.store.JournalLen()
		owner, err := node.pcf.newDRWAFinalityImport(node.store, &processMocks.HeaderValidatorMock{})
		after, rootErr := node.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, before, after)
		require.Equal(t, journal, node.store.JournalLen())
		return node, owner, err
	}
	t.Run("bound-shard-time", func(t *testing.T) {
		node, owner, err := construct(t, true, foreignMeta)
		require.NoError(t, err)
		require.NotNil(t, owner)
		require.True(t, process.DRWAFinalityImportHandler(node.pcf.drwaFinalityImport) == owner)
		require.NotNil(t, node.pcf.drwaFinalityImport.NativeActiveProfileParams())
	})
	t.Run("missing-shard-time", func(t *testing.T) {
		node, owner, err := construct(t, false, foreignMeta)
		require.ErrorIs(t, err, config.ErrDRWAProfileParams)
		require.Nil(t, owner)
		require.Nil(t, node.pcf.drwaFinalityImport)
	})
	t.Run("missing-shard-time-with-same-store-meta-holder", func(t *testing.T) {
		node, owner, err := construct(t, false, func(t *testing.T, node *qualSP222Shard) drwa.HeaderTimeSource {
			headers, sourceErr := drwaHeaderTimeSource(node.hook, node.store)
			require.NoError(t, sourceErr)
			require.True(t, headers.GetAccountsAdapter() == state.AccountsAdapter(node.store))
			return headers
		})
		require.ErrorIs(t, err, config.ErrDRWAProfileParams)
		require.Nil(t, owner)
		require.Nil(t, node.pcf.drwaFinalityImport)
		require.Nil(t, node.pcf.drwaFinalityImport.NativeActiveProfileParams())
		require.Nil(t, node.pcf.drwaShardHeaderTime.source)
	})
}
