package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// Test the epoch-only consumer's returned values as detached observations,
// including after a native store reopen. This is a local availability test;
// the fixture decoder is not an independently appointed authority.
func TestQualR24SP226EpochReadbackOwnership(t *testing.T) {
	n := sp226NodeNew(t)
	token := []byte(sp226Token)
	wantHash := n.deliver(1)
	wantCommitment := sp226Commitment(sp226References())
	_, err := n.store.Commit()
	require.NoError(t, err)

	reopened := qualSP224Reopen(t, n.store)
	reopenedGate, _ := sp226Gate(t, reopened)
	for _, gate := range []*LocalDependencyGate{n.gate, reopenedGate} {
		root, journal := qualSP224State(t, gate.codec.state.accounts)
		hash, commitment, err := gate.VerifyCurrentEpoch(token, 1)
		require.NoError(t, err)
		require.Equal(t, wantHash, hash)
		require.Equal(t, wantCommitment, commitment)
		// Returned values are caller-owned; editing a local copy must not
		// edit the selected store, or a subsequent independent observation.
		copy(hash, bytes.Repeat([]byte{0}, len(hash)))
		copy(commitment, bytes.Repeat([]byte{0}, len(commitment)))
		againHash, againCommitment, err := gate.VerifyCurrentEpoch(token, 1)
		require.NoError(t, err)
		require.Equal(t, wantHash, againHash)
		require.Equal(t, wantCommitment, againCommitment)
		after, afterJournal := qualSP224State(t, gate.codec.state.accounts)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
}

// The setup readiness consumer also checks its immutable initialization
// marker against the exact decoded current local CEB. Keep these component
// observations detached; this fixture supplies no independent native authority.
func TestQualR24SP226GenesisMarkerReadback(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	for _, n := range shards {
		owner := n.withSetup()
		token := ceb.body.token
		require.NoError(t, owner.Produce(token, 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
		current, _, err := n.gate.verifiedCurrentEpoch(token, 1)
		require.NoError(t, err)
		key := sp238SOuterKeyPlain(setupInitializedPrefix, string(token))
		raw := qualRegistryValue(t, n.store, string(key))
		root, journal := qualSP224State(t, n.store)
		require.NoError(t, owner.verifyGenesisSetupMarker(current, raw))

		// An unavailable detached body is an input read failure, not a
		// substitute initialization observation.
		unavailable := *current
		unavailable.body = nil
		require.Error(t, owner.verifyGenesisSetupMarker(&unavailable, raw))

		// A detached different observation must not be accepted in place
		// of the exact initialized item, or alter any retained state.
		require.ErrorIs(t, owner.verifyGenesisSetupMarker(current, nil), ErrSetupShard)
		require.NoError(t, owner.VerifySetupReadiness(token, 1))
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
}
