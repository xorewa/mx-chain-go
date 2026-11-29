package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The record bound is node configuration. Under every record bound from one
// byte up to the node's own, each of three operations of the bootstrap chain
// either refuses with nothing written and nothing sent, or does the whole
// thing exactly as under the node's own bound — never a shortened binding,
// key or commitment. The worlds are the real chain's: the registration's legs
// applied on three shards, the phase created.
//
//   - the metachain's knowledge of a shard's applied-leg item
//     (BurnForAllReadiness.AppliedLeg), under the admin effects' record bound;
//   - the metachain's replication of the bootstrap state
//     (BootstrapStateOrigin.Replicate), under the phase's record bound;
//   - a shard's application of that call (BootstrapState), under the shard
//     owner's record bound.
func TestQualSP238BootstrapChainUnderEveryRecordBound(t *testing.T) {
	c := sp238ChainNew(t)
	require.NoError(t, c.records.create(c.tr))
	_, err := c.meta.store.Commit()
	require.NoError(t, err)
	c.ready()
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	total := sp279Total(sp238BootstrapPrice, 3)
	const configured = 4096

	// 1. The applied-leg item.
	ids, err := c.readiness.Effects(c.token)
	require.NoError(t, err)
	key, value, err := c.shards[1].function.AppliedLeg(ids[len(ids)-1])
	require.NoError(t, err)
	effects := c.readiness.args.Effects.codec
	require.Equal(t, configured, effects.maxBytes)
	want, err := c.readiness.AppliedLeg(c.token, ids[len(ids)-1], 1, value)
	require.NoError(t, err)
	require.Equal(t, key, want)
	refused, given := 0, 0
	for bound := 1; bound <= configured; bound++ {
		effects.maxBytes = bound
		derived, legErr := c.readiness.AppliedLeg(c.token, ids[len(ids)-1], 1, value)
		if legErr != nil {
			require.ErrorIs(t, legErr, ErrBurnForAllNotReady, "bound %d", bound)
			require.Nil(t, derived, "bound %d", bound)
			require.Equal(t, 0, given, "bound %d refuses above a bound that gave the key", bound)
			refused++
			continue
		}
		require.Equal(t, want, derived, "bound %d", bound)
		given++
	}
	effects.maxBytes = configured
	require.NotZero(t, refused)
	require.NotZero(t, given)
	t.Logf("SP2-38_BOUNDS applied-leg item: refused under %d bounds, the same key under %d", refused, given)

	// 2. The replication.
	phase := c.origin.args.Phase.codec
	require.Equal(t, configured, phase.maxBytes)
	root, journal := qualSP224State(t, c.meta.store)
	reference := &vmcommon.VMOutput{}
	_, err = c.origin.Replicate(reference, c.token, total)
	require.NoError(t, err)
	calls := sp232Transfers(reference)
	require.Len(t, calls, 3)
	require.NoError(t, c.meta.store.RevertToSnapshot(journal))
	refused, given = 0, 0
	for bound := 1; bound <= configured; bound++ {
		phase.maxBytes = bound
		output := &vmcommon.VMOutput{}
		_, replicateErr := c.origin.Replicate(output, c.token, total)
		require.NoError(t, c.meta.store.RevertToSnapshot(journal), "bound %d", bound)
		after, _ := qualSP224State(t, c.meta.store)
		require.Equal(t, root, after, "bound %d", bound)
		if replicateErr != nil {
			require.Empty(t, output.OutputAccounts, "bound %d: nothing is sent", bound)
			require.Equal(t, 0, given, "bound %d refuses above a bound that replicated", bound)
			refused++
			continue
		}
		require.Equal(t, calls, sp232Transfers(output), "bound %d: the same three calls", bound)
		given++
	}
	phase.maxBytes = configured
	require.NotZero(t, refused)
	require.NotZero(t, given)
	t.Logf("SP2-38_BOUNDS replication: refused under %d bounds, the same three calls under %d", refused, given)

	// 3. A shard's application of the call.
	_, err = c.origin.Replicate(reference, c.token, total)
	require.NoError(t, err)
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	s := c.shards[0]
	if len(s.value(core.SystemAccountAddress, shardMemberKey(c.token))) == 0 {
		qualRecordPut(t, s.store, shardMemberKey(c.token), []byte{1})
		s.commit()
	}
	transfer := calls[0]
	shard := c.owners[0].codec
	require.Equal(t, configured, shard.maxBytes)
	shardRoot, shardJournal := qualSP224State(t, s.store)
	stateKey := append([]byte(bootstrapStateAckPrefix), qualA38Hash(c.binding)...)
	refused, given = 0, 0
	var written []byte
	for bound := 1; bound <= configured; bound++ {
		shard.maxBytes = bound
		applyErr := c.deliver(0, transfer)
		item := s.value(core.SystemAccountAddress, stateKey)
		require.NoError(t, s.store.RevertToSnapshot(shardJournal), "bound %d", bound)
		after, _ := qualSP224State(t, s.store)
		require.Equal(t, shardRoot, after, "bound %d", bound)
		if applyErr != nil {
			require.Empty(t, item, "bound %d: no acknowledgement item", bound)
			require.Equal(t, 0, given, "bound %d refuses above a bound that applied", bound)
			refused++
			continue
		}
		require.NotEmpty(t, item, "bound %d", bound)
		if written == nil {
			written = item
		}
		require.Equal(t, written, item, "bound %d: the same commitment", bound)
		given++
	}
	shard.maxBytes = configured
	require.NotZero(t, refused)
	require.NotZero(t, given)
	t.Logf("SP2-38_BOUNDS shard application: refused under %d bounds, the same commitment under %d", refused, given)

	// A fault of the store's account save is the error of the shard's call.
	failure := errors.New("selected account save fault")
	s.store.saveErr = failure
	require.ErrorIs(t, c.deliver(0, transfer), failure)
	s.store.saveErr = nil
	require.NoError(t, s.store.RevertToSnapshot(shardJournal))
	after, _ := qualSP224State(t, s.store)
	require.Equal(t, shardRoot, after)
	require.NoError(t, c.deliver(0, transfer), "and the same call then applies")
}
