package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The same ordinary native transfer used by the pinned upstream activation
// comparison, now with the shard's actual registry-settlement class bound
// into the factory's native import owner. No pending registration exists.
func TestQualR22SP222RegisteredOrdinaryTransfer(t *testing.T) {
	type snapshot struct {
		before, after               []byte
		balanceBefore, balanceAfter int64
		out                         *vmcommon.VMOutput
	}
	run := func(installed bool) snapshot {
		t.Helper()
		n := qualSP222ShardNode(t, installed)
		require.NoError(t, n.hook.SetCurrentHeader(&block.Header{Epoch: 12, Round: 440, Nonce: 5}))
		before, err := n.store.RootHash()
		require.NoError(t, err)
		journal := n.store.JournalLen()
		var importer *drwa.FinalityImport
		if installed {
			n.pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
			n.pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: n.pcf.bootstrapComponents.ShardCoordinator()}
			n.pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens = 8       // existing labelled fixture bound
			n.pcf.drwaInitialProgrammeStartup.Limits.AggregateBytes = 1 << 16 // existing labelled fixture bound
			owner, err := n.pcf.newDRWAFinalityImport(n.store, &processMocks.HeaderValidatorMock{})
			require.NoError(t, err)
			importer = owner.(*drwa.FinalityImport)
			registry := n.pcf.drwaShardRegistrySource.(*drwa.ShardRegistry)
			require.NoError(t, importer.BindRegistrySettlement(registry, n.pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens))
			h := &block.HeaderV3{Epoch: 12, Round: 440, Nonce: 5, LastExecutionResult: &block.ExecutionResultInfo{}}
			raw, err := n.pcf.coreData.InternalMarshalizer().Marshal(h)
			require.NoError(t, err)
			hash := n.pcf.coreData.Hasher().Compute(string(raw))
			require.NoError(t, importer.BeginBlock(h, hash))
			now, err := n.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, now)
			require.Equal(t, journal, n.store.JournalLen())
		}
		balanceBefore := n.balance(t, n.sender, qualSP225Ordinary)
		out, err := n.hook.ProcessBuiltInFunction(n.routes(qualSP225Ordinary)["transfer"])
		require.NoError(t, err)
		require.NotNil(t, out)
		require.Equal(t, vmcommon.Ok, out.ReturnCode)
		after, err := n.store.Commit()
		require.NoError(t, err)
		if importer != nil {
			importer.EndBlock(true)
		}
		balanceAfter := n.balance(t, n.sender, qualSP225Ordinary)
		require.Equal(t, balanceBefore-10, balanceAfter)
		require.NotEqual(t, before, after)
		now, err := n.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, after, now)
		require.Zero(t, n.store.JournalLen())
		return snapshot{before, after, balanceBefore, balanceAfter, out}
	}
	require.Equal(t, run(false), run(true))
}
