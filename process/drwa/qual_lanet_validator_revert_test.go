package drwa

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// DEFECTS 25, validator path, one level above ProcessBlockTransaction: what of
// a failed block survives the block processor's own account revert.
//
// The metablock processor refuses to start a block unless the user accounts
// journal is empty (process/block/metablock.go L231-234, ErrAccountStateDirty),
// so a block's account snapshot is journal length 0. When ProcessBlock fails,
// its deferred finishBlockFailure (metablock.go L216-218) restores the block
// accounts for an error that is vm.ErrDRWAExecution
// (process/block/shardblock.go L314-333, restoreBlockAccounts, baseProcess.go L2665), which calls
// revertCurrentBlock: RevertToSnapshot(0) on every accounts store
// (process/block/baseProcess.go L2665-2673, L2735-2747). This test applies that
// exact revert to the world's accounts after the failing validator call and
// compares the state with the state before the block; then it processes the
// same miniblock again, this time with the missing receipt held, and compares
// the result with the same miniblock processed on the same world before the
// failure, to show whether anything outside the accounts carries over.
//
// Not built: the metablock processor itself (its revert is reproduced, not
// run); the second store the node reverts (peer accounts) is not touched by a
// registration.

type lanetRevertState struct {
	RootHash      string `json:"root_hash"`
	Journal       int    `json:"journal_len"`
	IntentStatus  string `json:"intent_status"`
	RegistryCount uint64 `json:"registry_count"`
	OrdinaryExec  bool   `json:"ordinary_transfer_owner_executed"`
}

func (b *lanetBlock) revertState(t *testing.T) lanetRevertState {
	t.Helper()
	root, err := b.bw.w.store.RootHash()
	require.NoError(t, err)
	res := &lanetCoordinatorResult{}
	b.coordinatorState(t, res)
	return lanetRevertState{RootHash: hex.EncodeToString(root), Journal: b.bw.w.store.JournalLen(),
		IntentStatus: res.IntentStatus, RegistryCount: res.RegistryCount, OrdinaryExec: res.OrdinaryExecuted}
}

func TestQualLanetValidatorBlockRevertAfterMissingReceipt(t *testing.T) {
	var second []byte
	b := lanetBlockBuild(t, func(b *lanetBlock) {
		r, bw, w := b.r, b.bw, b.bw.w
		b.entries = append(b.entries, lanetBlockEntry{"1 accepted registration", w.tx, w.receipt, w.hash})
		twoCertificates := qualRecordFrame(r.certificates.admission, r.certificates.possession)
		tx, receipt, hash := bw.sign(lanetRegistrationData(r, twoCertificates), big.NewInt(1000), 60000000, 1, false)
		second = hash
		b.entries = append(b.entries, lanetBlockEntry{"2 lease-bound registration", tx, receipt, hash})
	})
	held := b.pool.receipts[string(second)]
	require.NotNil(t, held, "the world produced the second original's receipt")
	w := b.bw.w

	mbHash, err := core.CalculateHash(integrationtests.TestMarshalizer, integrationtests.TestHasher, b.mb)
	require.NoError(t, err)
	pool := dataRetrieverMock.NewPoolsHolderMock()
	pool.MiniBlocks().Put(mbHash, b.mb, 0)
	infos := func() []*data.MiniBlockInfo {
		return []*data.MiniBlockInfo{{Hash: mbHash, SenderShardID: b.sourceShard, Round: 1}}
	}
	tc := lanetCoordinatorFor(t, b, pool, infos)
	body := &block.Body{MiniBlocks: []*block.MiniBlock{b.mb}}
	metaHeader := &block.MetaBlockV3{Epoch: w.header.GetEpoch(), Round: 2, TimestampMs: w.header.GetTimeStamp(), ChainID: w.header.GetChainID()}
	validate := func() error {
		tc.CreateBlockStarted()
		b.metaNotifier()
		tc.RequestBlockTransactions(body)
		return tc.ProcessBlockTransaction(metaHeader, body, func() time.Duration { return time.Hour })
	}
	revertBlock := func() {
		// revertCurrentBlock: RevertToSnapshot(0), baseProcess.go L2735-2747.
		require.NoError(t, w.store.RevertToSnapshot(0))
	}

	before := b.revertState(t)
	require.Equal(t, 0, before.Journal, "a block starts with an empty journal (metablock.go L231)")

	// Reference: the same miniblock with every receipt held, on this world.
	require.NoError(t, validate())
	reference := b.revertState(t)
	revertBlock()
	require.Equal(t, before, b.revertState(t), "the reference run is fully reverted")

	// The block whose second original is pooled without its receipt. Lane T
	// pinned here, as a MEASUREMENT of DEFECTS item 25, that it FAILED with
	// vm.ErrDRWAExecution and left the first registration's writes in the
	// accounts until the block-level revert. With construction C (owner
	// decision 80, conditional) the lease authenticates the original itself:
	// the block validates and ends as the reference. Moved by Lane E in the
	// commit of the lease's consumer. WHAT THIS TEST NO LONGER SHOWS: the
	// revert after a FAILING block - that needs another cause of a block-level
	// failure and is Lane T's to restore.
	delete(b.pool.receipts, string(second))
	require.NoError(t, validate())
	afterError := b.revertState(t)
	require.Equal(t, reference, afterError, "without the receipt the block ends as with it")
	revertBlock()
	afterRevert := b.revertState(t)

	// The same miniblock again, the receipt now held: any state outside the
	// accounts that the failure left behind would make it differ from the
	// reference.
	b.pool.receipts[string(second)] = held
	require.NoError(t, validate())
	again := b.revertState(t)

	for name, s := range map[string]lanetRevertState{"before": before, "reference": reference, "after_error": afterError, "after_revert": afterRevert, "again_with_receipt": again} {
		out, _ := json.Marshal(s)
		t.Logf("LANET_VALIDATOR_REVERT %s %s", name, out)
	}
	require.Equal(t, "CONSUMED", afterError.IntentStatus)
	require.Greater(t, afterError.Journal, 0)
	require.Equal(t, before, afterRevert, "the block-level revert restores the accounts: root, journal, intent, registry, ordinary")
	require.Equal(t, reference, again, "nothing outside the accounts carries over from the failed block")
}
