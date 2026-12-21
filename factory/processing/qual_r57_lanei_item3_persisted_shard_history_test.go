package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane I item 3 (Round 57), persisted shard follow-up: the shard INITIAL
// readers of a node restarted into an execution shard at a later epoch take
// the anchored own-shard genesis (HolderPriorChain, and the history owner's
// own chain for the selected-meta replay's first-header check), never the
// rootless placeholder its chain holds.
var r57ShardRestarts = []struct {
	name string
	from uint32
}{
	{"shard0-to-shard1", 0},
	{"meta-to-shard1", core.MetachainShardId},
}

const r57Shard = uint32(1)

func r57ShardPair(t *testing.T, from uint32) (fresh, restarted *r57MetaNode) {
	t.Helper()
	fresh, err := r57NewNode(t, r57Shard, false, r57Shard, r57Epoch, "valid")
	require.NoError(t, err)
	restarted, err = r57NewNode(t, r57Shard, true, from, r57Epoch, "valid")
	require.NoError(t, err)
	require.Equal(t, fresh.genesisHash, restarted.genesisHash)
	require.Equal(t, fresh.priorHash, restarted.priorHash)
	require.Empty(t, restarted.chain.GetGenesisHeader().GetRootHash(), "the restarted chain holds the placeholder")
	require.False(t, fresh.source.history.persisted)
	require.True(t, restarted.source.history.persisted)
	require.Equal(t, fresh.source.history.genesis, restarted.source.history.genesis)
	require.Equal(t, fresh.genesisRaw, restarted.source.history.genesis)
	require.Equal(t, fresh.genesisHash, restarted.source.history.chain.GetGenesisHeaderHash(),
		"the persisted shard owner reads the anchored genesis")
	require.NoError(t, fresh.source.RegistrySettlementReady())
	require.NoError(t, restarted.source.RegistrySettlementReady())
	return fresh, restarted
}

func (n *r57MetaNode) retainMetaGenesis(t *testing.T) {
	t.Helper()
	identity := n.pcf.drwaInitialPlaneIdentity()
	require.NotNil(t, identity)
	if _, err := n.service.GetStorer(dataRetriever.MetaBlockUnit); err != nil {
		storer, _ := qualEvidenceNativeStorer(t, t.TempDir(), dataRetriever.MetaBlockUnit, 0)
		n.service.AddStorer(dataRetriever.MetaBlockUnit, storer)
	}
	storer, err := n.service.GetStorer(dataRetriever.MetaBlockUnit)
	require.NoError(t, err)
	require.NoError(t, storer.PutInEpoch(identity.GenesisHash(), identity.Header(), 0))
	require.NoError(t, n.source.RetainNativeRecord(dataRetriever.MetaBlockUnit, core.MetachainShardId, 0,
		identity.GenesisHash(), identity.Header(), n.pcf.coreData.Hasher().Compute("r57 retained metachain genesis consumer")))
}

func (n *r57MetaNode) shardBinding(t *testing.T) drwa.NativeInitialPlaneBinding {
	t.Helper()
	identity := n.pcf.drwaInitialPlaneIdentity()
	require.NotNil(t, identity)
	digest, err := core.CalculateHash(n.pcf.coreData.InternalMarshalizer(), n.pcf.coreData.Hasher(), n.executing())
	require.NoError(t, err)
	return drwa.NativeInitialPlaneBinding{Shard: n.shard, Executing: digest, Predecessor: n.priorHash, Root: n.root,
		Domain: identity.Domain(), GenesisHash: identity.GenesisHash(), GenesisRoot: n.genesisRoot}
}

// The proof and red test: fresh and restarted shard nodes on the same chain
// give the shard INITIAL operation's plane check (VerifyNativeShardInitialPlane)
// the same outcome, class, roots, retained evidence and INITIAL profile, and
// the selected-meta replay the same steps. On 57064484cff the restarted node
// refused publicly at its own-shard local genesis (the placeholder) where the
// fresh node continued, and its replay refused at the first header.
func TestQualR57LaneIPersistedShardInitialMatchesFresh(t *testing.T) {
	for _, restart := range r57ShardRestarts {
		t.Run(restart.name, func(t *testing.T) {
			fresh, restarted := r57ShardPair(t, restart.from)

			// 1. The plane check passes the network and own-shard genesis
			// and the selected-meta predecessor on both nodes, and stops at
			// the next stage: this fixture retains no metachain header
			// (node-local on both).
			freshOutcome := fresh.initialOperation(t)
			restartedOutcome := restarted.initialOperation(t)
			require.Equal(t, vm.DRWANodeLocal, freshOutcome.class, "%v", freshOutcome.err)
			require.ErrorContains(t, restartedOutcome.err, "retained metachain header", "past the own-shard local genesis")
			r57RequireSameOutcome(t, freshOutcome, restartedOutcome)

			// 2. The resumable selected-meta replay from genesis: the first
			// header is checked against the anchored genesis on both.
			for step := 0; step < 3; step++ {
				freshHash, freshNonce, freshErr := fresh.source.resumeSelectedMetaPredecessor(fresh.shardBinding(t))
				restartedHash, restartedNonce, restartedErr := restarted.source.resumeSelectedMetaPredecessor(restarted.shardBinding(t))
				require.Equal(t, vm.ClassOfDRWAError(freshErr), vm.ClassOfDRWAError(restartedErr), "step %d: %v / %v", step, freshErr, restartedErr)
				if freshErr != nil {
					require.EqualError(t, restartedErr, freshErr.Error())
					continue
				}
				require.NoError(t, restartedErr)
				require.Equal(t, freshHash, restartedHash)
				require.Equal(t, freshNonce, restartedNonce)
				require.Equal(t, fresh.pcf.drwaInitialPlaneIdentity().GenesisHash(), restartedHash, "the selected predecessor is the metachain genesis")
			}

			// 3. With the metachain genesis retained, the plane check goes on
			// to the same outcome on both nodes.
			fresh.retainMetaGenesis(t)
			restarted.retainMetaGenesis(t)
			r57RequireSameOutcome(t, fresh.initialOperation(t), restarted.initialOperation(t))
		})
	}
}

// Missing and corrupt anchor and history on a persisted shard: node-local or
// a startup abort, never public.
func TestQualR57LaneIPersistedShardHistoryRefusals(t *testing.T) {
	t.Run("startup", func(t *testing.T) {
		for _, mode := range []string{"missing-pin", "wrong-pin", "torn-record"} {
			t.Run(mode, func(t *testing.T) {
				seed := mode
				if mode == "torn-record" {
					seed = "valid"
				}
				r57CorruptRecord = mode == "torn-record"
				t.Cleanup(func() { r57CorruptRecord = false })
				node, err := r57NewNode(t, r57Shard, true, 0, r57Epoch, seed)
				require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
				require.Nil(t, node.finality)
			})
		}
	})
	t.Run("at-use", func(t *testing.T) {
		for _, fault := range []string{"missing-ancestor", "corrupt-ancestor"} {
			t.Run(fault, func(t *testing.T) {
				fresh, restarted := r57ShardPair(t, 0)
				for _, n := range []*r57MetaNode{fresh, restarted} {
					storer, err := n.service.GetStorer(dataRetriever.GetHeadersDataUnit(r57Shard))
					require.NoError(t, err)
					if fault == "missing-ancestor" {
						require.NoError(t, storer.RemoveFromCurrentEpoch(n.firstHash))
					} else {
						other, e := n.pcf.coreData.InternalMarshalizer().Marshal(&block.HeaderV3{ShardID: r57Shard, Nonce: 1, Round: 1001,
							Epoch: n.epoch, ChainID: []byte(n.pcf.coreData.ChainID()), SoftwareVersion: []byte("other")})
						require.NoError(t, e)
						require.NoError(t, storer.Put(n.firstHash, other))
					}
				}
				// The first attempt cannot finish the one-read selected-meta
				// walk: pending (retried, never public); the resumable replay
				// of the next attempt classes the record: node-local.
				freshOutcome := fresh.initialOperation(t)
				restartedOutcome := restarted.initialOperation(t)
				require.ErrorIs(t, restartedOutcome.err, vm.ErrDRWAExecution, "never public")
				require.Equal(t, vm.DRWAPending, restartedOutcome.class, "%v", restartedOutcome.err)
				r57RequireSameOutcome(t, freshOutcome, restartedOutcome)
				freshOutcome = fresh.initialOperation(t)
				restartedOutcome = restarted.initialOperation(t)
				require.ErrorIs(t, restartedOutcome.err, vm.ErrDRWAExecution, "this node's own record: node-local")
				require.Equal(t, vm.DRWANodeLocal, restartedOutcome.class, "%v", restartedOutcome.err)
				r57RequireSameOutcome(t, freshOutcome, restartedOutcome)
			})
		}
	})
}
