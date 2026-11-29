package processing

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
)

// DEFECTS item 26 at the factory: the block processor's stores get their
// rollback status only on a node that enforces DRWA. With the factory of a
// DRWA deployment both stores retain a failed revert and refuse the commit;
// with the factory of a node without DRWA neither does, on the metachain and
// on a shard alike. A store of an enforcing node that has no such status
// refuses the construction.
func TestQualSP221FactoryEnforcesTheRollbackStatusOnDRWANodesOnly(t *testing.T) {
	for _, shard := range []uint32{core.MetachainShardId, 0} {
		for _, deployment := range []bool{false, true} {
			user := qualSP225ShardStore(t, bytes.Repeat([]byte{1}, 32))
			peer := integrationtests.CreateInMemoryShardAccountsDB()
			pcf := qualSP225Factory(t, shard, deployment, user, peer)
			require.Equal(t, deployment, pcf.isDRWADeployment())
			stores := map[state.AccountsDbIdentifier]state.AccountsAdapter{state.UserAccountsState: user, state.PeerAccountsState: peer}
			require.NoError(t, pcf.enforceDRWARollbackStatus(stores))
			for _, store := range []*state.AccountsDB{user, peer} {
				require.Same(t, state.ErrSnapshotValueOutOfBounds, store.RevertToSnapshot(store.JournalLen()+1))
				_, commitErr := store.Commit()
				if deployment {
					require.ErrorIs(t, store.RollbackFailure(), state.ErrRollbackFailed, "shard %d", shard)
					require.ErrorIs(t, commitErr, state.ErrRollbackFailed, "shard %d", shard)
					continue
				}
				require.NoError(t, store.RollbackFailure(), "shard %d: an ordinary node's store keeps no status", shard)
				require.NoError(t, commitErr, "shard %d: and refuses no commit", shard)
			}
			// A store without the status.
			bare := map[state.AccountsDbIdentifier]state.AccountsAdapter{state.UserAccountsState: &stateMock.AccountsStub{}}
			err := pcf.enforceDRWARollbackStatus(bare)
			if deployment {
				require.ErrorIs(t, err, process.ErrWrongTypeAssertion)
			} else {
				require.NoError(t, err)
			}
		}
	}
}
