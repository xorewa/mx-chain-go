package drwa

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// A shared cause of a block-level failure for the block world of
// qual_lanet_lease_miniblock_test.go, usable by Lane T (validator revert),
// Lane H (K33, a block with the activation reverted) and Lane S (seal and
// open in a reverted block).
//
// The cause is upstream's own and concerns an ORDINARY transaction placed
// after the DRWA original(s) and the world's ordinary transaction in the same
// miniblock, so no DRWA correction can remove it: the validator's block time
// runs out before that follower. The transaction preprocessor asks for the
// remaining time once before each transaction it processes for the block and
// returns process.ErrTimeIsOut when there is none
// (process/block/preprocess/transactions.go L614-617, processTxsToMe, a part
// DRWA does not change); the coordinator's ProcessBlockTransaction turns the
// remaining time into that check (process/coordinator/process.go L349-351)
// and returns the error, and the metachain block processor's ProcessBlock
// fails the block with it. Measured below on this candidate: one time check
// per transaction, before it (TestQualLanetSharedFailureMEASUREMENTTimeChecks).
//
// Measured and NOT usable as the cause (pinned below as measurements): a
// follower whose nonce skips one is not a block failure (the miniblock is
// processed to its end and the follower does not execute); a follower missing
// from the pool fails the miniblock before any transaction executes
// ("nil transaction", index -1), so nothing of the DRWA originals would be
// there to revert, and the coordinator construction here requires every
// transaction in the pool.
//
// Not built: the metachain block processor. The node's own reaction to a
// failed block is reproduced on the world's user accounts store, not run: on
// any processing error, finishBlockFailure (process/block/shardblock.go
// L314-333) calls restoreBlockAccounts for vm.ErrDRWAExecution and
// revertBlockProposalState otherwise (process/block/baseProcess.go
// L2647-2663), which calls restoreBlockAccounts when the system VM reports a
// configured native call and RevertCurrentBlock otherwise; both end in
// revertCurrentBlock's RevertToSnapshot(0) on every accounts store
// (baseProcess.go L2665-2673, L2735-2747). lanetRevertBlock applies that step
// to the user store only; the peer store is not touched.

// lanetFollowerKind names the upstream refusal appended by lanetFailingFollower.
type lanetFollowerKind string

const (
	// lanetFollowerNonceGap: an ordinary transaction from the world's key whose
	// nonce skips one (the next expected nonce plus one).
	lanetFollowerNonceGap lanetFollowerKind = "nonce gap"
	// lanetFollowerMissing: an ordinary transaction whose hash is in the
	// miniblock and which is absent from the validator's pool.
	lanetFollowerMissing lanetFollowerKind = "missing from the pool"
	// lanetFollowerTimeOut: a valid ordinary transaction at the next nonce,
	// before which the validator's block time runs out
	// (lanetValidatorTimeOutAtFollower). This is the shared failure cause.
	lanetFollowerTimeOut lanetFollowerKind = "block time out before it"
)

// lanetBlockOption completes a built block before it is processed.
type lanetBlockOption func(t *testing.T, b *lanetBlock)

// lanetFailingFollower appends, after every transaction already in the
// miniblock (the DRWA originals and the world's ordinary transaction), one
// ordinary transaction that upstream refuses as kind says.
func lanetFailingFollower(kind lanetFollowerKind) lanetBlockOption {
	return func(t *testing.T, b *lanetBlock) {
		t.Helper()
		next := uint64(len(b.entries))
		nonce := next
		if kind == lanetFollowerNonceGap {
			nonce = next + 1
		}
		data := []byte(fmt.Sprintf("transferOwnership@%x@%x", []byte("AAA-abcdef"), bytes.Repeat([]byte{3}, 32)))
		tx, receipt, hash := b.bw.sign(data, big.NewInt(0), 1000000, nonce, false)
		b.entries = append(b.entries, lanetBlockEntry{fmt.Sprintf("%d ordinary follower (%s, nonce %d, next expected %d)", len(b.entries)+1, kind, nonce, next), tx, receipt, hash})
		if kind != lanetFollowerMissing {
			b.pool.cache.Put(hash, tx, 0)
			if receipt != nil {
				b.pool.receipts[string(hash)] = receipt
			}
		}
		b.mb.TxHashes = append(b.mb.TxHashes, hash)
	}
}

// lanetBlockBuildPrepared is lanetBlockBuildSeeded for a DRWA original other
// than the registration: plant runs where lanetBlockBuildSeeded's change runs
// (after the registration fixture exists, while the world seeds state);
// install runs where its after runs; the miniblock's first original is
// original(r), signed with the world's key at nonce 0, value 0, with the
// world's own transaction gas; phase, when set, is the seed's reader and is
// returned for the caller to read after the block. The registration the world
// itself signs is not put in the miniblock. opts complete the block.
func lanetBlockBuildPrepared(t *testing.T,
	plant func(r *sp238Registration, accounts state.AccountsAdapter),
	original func(r *sp238Registration) []byte,
	install func(r *sp238Registration),
	phase func() []byte,
	originals func(b *lanetBlock),
	enabledAt func(uint32, uint64) bool,
	opts ...lanetBlockOption) (*lanetBlock, func() []byte) {
	t.Helper()
	var after []func(r *sp238Registration)
	if install != nil {
		after = append(after, install)
	}
	b := lanetBlockBuildSeeded(t, func(b *lanetBlock) {
		tx, receipt, hash := b.bw.sign(original(b.r), big.NewInt(0), b.bw.w.tx.GasLimit, 0, false)
		b.entries = append(b.entries, lanetBlockEntry{"1 prepared original", tx, receipt, hash})
		if originals != nil {
			originals(b)
		}
	}, enabledAt, plant, after...)
	for _, opt := range opts {
		opt(t, b)
	}
	return b, phase
}

// lanetValidatorOf builds the transaction coordinator's validator path over
// b's miniblock (as TestQualLanetValidatorBlockRevertAfterMissingReceipt
// does). Call it after every option has completed the miniblock.
func lanetValidatorOf(t *testing.T, b *lanetBlock) func() error {
	t.Helper()
	return lanetValidatorTimed(t, b, func() time.Duration { return time.Hour })
}

// lanetValidatorTimed is lanetValidatorOf whose block time is remaining.
func lanetValidatorTimed(t *testing.T, b *lanetBlock, remaining func() time.Duration) func() error {
	t.Helper()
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
	return func() error {
		tc.CreateBlockStarted()
		b.metaNotifier()
		tc.RequestBlockTransactions(body)
		return tc.ProcessBlockTransaction(metaHeader, body, remaining)
	}
}

// lanetValidatorTimeOutAtFollower is the validator path whose block time runs
// out at the time check before the miniblock's last transaction (the
// follower appended by lanetFailingFollower(lanetFollowerTimeOut)): every
// transaction before it is processed, the follower is not, and the call
// returns process.ErrTimeIsOut. It relies on the measured one check per
// transaction; it fails the test if the follower is not the last entry.
func lanetValidatorTimeOutAtFollower(t *testing.T, b *lanetBlock) func() error {
	t.Helper()
	last := b.entries[len(b.entries)-1].label
	require.Contains(t, last, string(lanetFollowerTimeOut), "the follower is the miniblock's last transaction")
	cut := len(b.entries)
	return func() error {
		calls := 0
		return lanetValidatorTimed(t, b, func() time.Duration {
			calls++
			if calls >= cut {
				return -1
			}
			return time.Hour
		})()
	}
}

// lanetRevertBlock is the node's own step reproduced on the user store, not
// the block processor run: revertCurrentBlock's RevertToSnapshot(0)
// (process/block/baseProcess.go L2735-2747), reached from finishBlockFailure
// (process/block/shardblock.go L314-333) through restoreBlockAccounts or
// RevertCurrentBlock (baseProcess.go L2647-2673). A block starts with an empty
// journal (metablock.go L231), so snapshot 0 is the state before the block.
func lanetRevertBlock(t *testing.T, b *lanetBlock) {
	t.Helper()
	require.NoError(t, b.bw.w.store.RevertToSnapshot(0))
}

// MEASUREMENT: an upstream refusal of an ordinary follower, at the
// preprocessor (ProcessMiniBlock) and at the coordinator's validator path.
// Pinned as measured on this candidate.
func TestQualLanetSharedFailureMEASUREMENTFollowerRefusals(t *testing.T) {
	t.Run(string(lanetFollowerNonceGap), func(t *testing.T) {
		b := lanetBlockNew(t, "none")
		lanetFailingFollower(lanetFollowerNonceGap)(t, b)
		res := b.run(t, 1)
		out, _ := json.Marshal(res)
		t.Logf("LANET_SHARED_FAILURE miniblock %q %s", lanetFollowerNonceGap, out)
		require.Empty(t, res.Err, "MEASURED: a nonce gap is not a miniblock failure")
		require.Equal(t, len(b.entries)-1, res.Index, "the miniblock is processed to its end")
		require.Equal(t, "successor (transferOwnership executed)", res.AAAOwner, "the world's ordinary transaction executes, the follower does not")
		lanetRevertBlock(t, b)
		err := lanetValidatorOf(t, b)()
		t.Logf("LANET_SHARED_FAILURE validator %q error=%q journal=%d", lanetFollowerNonceGap, lanetErr(err), b.bw.w.store.JournalLen())
		require.NoError(t, err, "MEASURED: a nonce gap is not a block failure on the validator path")
	})
	t.Run(string(lanetFollowerMissing), func(t *testing.T) {
		b := lanetBlockNew(t, "none")
		lanetFailingFollower(lanetFollowerMissing)(t, b)
		res := b.run(t, 1)
		out, _ := json.Marshal(res)
		t.Logf("LANET_SHARED_FAILURE miniblock %q %s", lanetFollowerMissing, out)
		require.Equal(t, "nil transaction", res.Err, "MEASURED: the miniblock fails")
		require.Equal(t, -1, res.Index, "before any transaction")
		require.Equal(t, "OPEN", res.IntentStatus, "nothing of the registration is there to revert")
		require.Equal(t, "sender (unchanged)", res.AAAOwner)
	})
}

// MEASUREMENT: the validator path asks for the remaining block time once
// before each transaction of the miniblock; a cut-off at call k stops the
// block before its k-th transaction with process.ErrTimeIsOut.
func TestQualLanetSharedFailureMEASUREMENTTimeChecks(t *testing.T) {
	b := lanetBlockNew(t, "none")
	lanetFailingFollower(lanetFollowerTimeOut)(t, b)
	calls := 0
	require.NoError(t, lanetValidatorTimed(t, b, func() time.Duration { calls++; return time.Hour })())
	t.Logf("LANET_SHARED_FAILURE time checks entries=%d calls=%d", len(b.entries), calls)
	require.Equal(t, len(b.entries), calls, "one time check per transaction")
	lanetRevertBlock(t, b)
	for cut := 1; cut <= calls; cut++ {
		n := 0
		err := lanetValidatorTimed(t, b, func() time.Duration {
			n++
			if n >= cut {
				return -1
			}
			return time.Hour
		})()
		res := &lanetCoordinatorResult{}
		b.coordinatorState(t, res)
		t.Logf("LANET_SHARED_FAILURE cut=%d/%d error=%q journal=%d intent=%s registry=%d ordinary=%v", cut, calls, lanetErr(err), b.bw.w.store.JournalLen(), res.IntentStatus, res.RegistryCount, res.OrdinaryExecuted)
		require.ErrorIs(t, err, process.ErrTimeIsOut, "cut %d", cut)
		lanetRevertBlock(t, b)
	}
}

// Lane T's validator-revert pin, restored with the shared cause (the old
// pin's cause, the missing receipt of DEFECTS item 25, is gone with
// construction C; TestQualLanetValidatorBlockRevertAfterMissingReceipt keeps
// Lane E's corrected form). A block with an accepted registration, a refused
// registration, the world's ordinary transaction and a follower before which
// the block time runs out: the validator path fails with
// process.ErrTimeIsOut after the registration's writes; the node's own revert
// step (lanetRevertBlock, reproduced on the user store, not the block
// processor run) restores the state before the block; the same miniblock in
// full time then ends as the reference.
func TestQualLanetSharedFailureValidatorRevertAfterAFailingBlock(t *testing.T) {
	b := lanetBlockNew(t, "none")
	lanetFailingFollower(lanetFollowerTimeOut)(t, b)
	before := b.revertState(t)
	require.Equal(t, 0, before.Journal, "a block starts with an empty journal (metablock.go L231)")

	require.NoError(t, lanetValidatorOf(t, b)())
	reference := b.revertState(t)
	lanetRevertBlock(t, b)
	require.Equal(t, before, b.revertState(t), "the reference run is fully reverted")

	failErr := lanetValidatorTimeOutAtFollower(t, b)()
	require.ErrorIs(t, failErr, process.ErrTimeIsOut)
	afterError := b.revertState(t)
	lanetRevertBlock(t, b)
	afterRevert := b.revertState(t)
	require.NoError(t, lanetValidatorOf(t, b)())
	again := b.revertState(t)

	for name, s := range map[string]lanetRevertState{"before": before, "reference": reference, "after_error": afterError, "after_revert": afterRevert, "again_full_time": again} {
		out, _ := json.Marshal(s)
		t.Logf("LANET_SHARED_FAILURE_REVERT %s %s", name, out)
	}
	require.Equal(t, "CONSUMED", afterError.IntentStatus, "the failing block had already written the accepted registration")
	require.Equal(t, uint64(1), afterError.RegistryCount)
	require.True(t, afterError.OrdinaryExec, "the world's ordinary transaction ran before the time ran out")
	require.Greater(t, afterError.Journal, 0)
	require.Equal(t, before, afterRevert, "the block-level revert restores the accounts: root, journal, intent, registry, ordinary")
	require.Equal(t, reference, again, "nothing outside the accounts carries over from the failed block")
}

// lanetBlockBuildPrepared and the shared cause, built without a seed (Lane
// S's sp238SSeed is not on this head) and with the registration's data as the
// prepared original. The helper signs the prepared original with value 0, as
// a seal or an open is sent; a registration sent with value 0 is not
// accepted here (measured: the intent stays OPEN), so this test shows the
// helper's construction and the shared cause, not a DRWA original that
// executes: the prepared original is the miniblock's first transaction at
// nonce 0, value 0, with the world's own gas; the world's ordinary
// transaction runs; the block fails at the follower with process.ErrTimeIsOut
// and the revert restores the state before it.
func TestQualLanetSharedFailurePreparedBuilderWithARegistrationOriginal(t *testing.T) {
	b, phase := lanetBlockBuildPrepared(t, nil, func(r *sp238Registration) []byte { return lanetRegistrationData(r, nil) }, nil, nil, nil, nil,
		lanetFailingFollower(lanetFollowerTimeOut))
	require.Nil(t, phase)
	first := b.entries[0]
	require.Equal(t, "1 prepared original", first.label)
	require.Equal(t, uint64(0), first.tx.Nonce)
	require.Zero(t, first.tx.Value.Sign())
	require.Equal(t, b.bw.w.tx.GasLimit, first.tx.GasLimit)
	before := b.revertState(t)
	failErr := lanetValidatorTimeOutAtFollower(t, b)()
	require.ErrorIs(t, failErr, process.ErrTimeIsOut)
	afterError := b.revertState(t)
	out, _ := json.Marshal(afterError)
	t.Logf("LANET_SHARED_FAILURE_PREPARED after_error %s", out)
	require.Equal(t, "OPEN", afterError.IntentStatus, "MEASURED: a registration with value 0 is not accepted")
	require.True(t, afterError.OrdinaryExec, "the world's ordinary transaction ran before the time ran out")
	require.Greater(t, afterError.Journal, 0)
	lanetRevertBlock(t, b)
	require.Equal(t, before, b.revertState(t), "the revert restores the state before the block")
}
