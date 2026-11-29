package drwa

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
)

// sp238HK33State is what a block with the activation in it may change.
type sp238HK33State struct {
	Root       []byte
	Journal    int
	Activation string
	Genesis    int
	Pointer    int
	Lifecycle  int
	Phase      string
}

// K.13 inventory case K33: "rollback/reorg of a block containing activation
// and its evidence or dependents: recompute to the same canonical state on
// the winning branch, with no orphan activation, CEB/current pointer, LRC
// state, action-class nonce, protected-state write or usable local
// replication". Here: a metachain miniblock whose first transaction is the
// issuer's ACTIVATION of a registered token, processed through the real
// transaction preprocessor and the transaction coordinator's validator path
// (Lane T's block-level world, lanetBlockBuildPrepared, with this lane's
// seed), followed by the world's ordinary transaction and a follower before
// which the block time runs out. The block fails with upstream
// process.ErrTimeIsOut AFTER the activation executed and wrote; the node's
// own revert step then restores the accounts, and the same miniblock in full
// time ends exactly as the reference run.
//
// LIMIT (Lane T's, stated as given): the block revert is REPRODUCED, not run
// - lanetRevertBlock is revertCurrentBlock's RevertToSnapshot(0) on the user
// store. metablock.ProcessBlock, RevertCurrentBlock itself and the peer
// store are not in this world; the routes finishBlockFailure takes are shown
// in process/block/qual_lanet_finish_failure_routes_test.go. Not shown: a
// reorg to another branch, and the shards' replicas (nothing is replicated
// in this world).
func TestQualSP238K33BlockWithTheActivationFailsAndIsReverted(t *testing.T) {
	e := &sp238Entry{}
	e.defaults(t)
	b, _ := lanetBlockBuildPrepared(t,
		func(r *sp238Registration, accounts state.AccountsAdapter) { e.plant(r, accounts) },
		func(*sp238Registration) []byte { return e.data },
		func(*sp238Registration) { e.install() },
		nil, nil, nil, lanetFailingFollower(lanetFollowerTimeOut))
	require.Equal(t, "1 prepared original", b.entries[0].label)

	epoch := qualA38U64(1)
	read := func() sp238HK33State {
		store := b.bw.w.store
		root, err := store.RootHash()
		require.NoError(t, err)
		s := sp238HK33State{Root: root, Journal: store.JournalLen(),
			Genesis:   len(e.value(append([]byte(currentLocalBodyPrefix), qualRecordFrame(e.token, epoch)...))),
			Pointer:   len(e.value(append([]byte(currentLocalPointerPrefix), qualRecordFrame(e.token)...))),
			Lifecycle: len(e.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(e.token)...)))}
		s.Activation = string(qualA38Split(e.value(append([]byte(registrationActivationPrefix), e.token...)))[2])
		s.Phase = string(qualA38Split(e.value(e.phaseKey))[1])
		return s
	}

	before := read()
	require.Equal(t, 0, before.Journal, "a block starts with an empty journal")
	require.Equal(t, "BootstrapDeny", before.Activation)
	require.Equal(t, "PENDING", before.Phase)
	require.Zero(t, before.Genesis+before.Pointer+before.Lifecycle)

	// The reference: the same miniblock in full time.
	require.NoError(t, lanetValidatorOf(t, b)())
	reference := read()
	require.Equal(t, "Active", reference.Activation, "the activation executes in this world")
	require.Equal(t, "COMPLETE", reference.Phase)
	require.NotZero(t, reference.Genesis)
	require.NotZero(t, reference.Pointer)
	require.NotZero(t, reference.Lifecycle)
	lanetRevertBlock(t, b)
	require.Equal(t, before, read(), "the reference run is fully reverted")

	// The failing block: the activation has executed and written when the
	// block fails.
	failErr := lanetValidatorTimeOutAtFollower(t, b)()
	require.ErrorIs(t, failErr, process.ErrTimeIsOut)
	afterError := read()
	require.Equal(t, "Active", afterError.Activation, "the failing block had already activated the token")
	require.Equal(t, "COMPLETE", afterError.Phase)
	require.NotZero(t, afterError.Genesis)
	require.Greater(t, afterError.Journal, 0)

	lanetRevertBlock(t, b)
	afterRevert := read()
	require.Equal(t, before, afterRevert,
		"the block-level revert leaves no activation: BootstrapDeny, no genesis body, no current pointer, no lifecycle record, the phase pending, the same root")

	// The winning branch: the same miniblock in full time.
	require.NoError(t, lanetValidatorOf(t, b)())
	again := read()
	require.Equal(t, reference, again, "recomputed to the same state; nothing outside the accounts carried over from the failed block")

	for name, s := range map[string]sp238HK33State{"before": before, "reference": reference, "after_error": afterError, "after_revert": afterRevert, "again": again} {
		out, _ := json.Marshal(s)
		t.Logf("SP2-38_K33 %s %s", name, out)
	}
}
