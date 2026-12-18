package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// EXT-4 (devnet Round 54): a validator retains a header and the header proof
// it received while assigned to one shard. After a shuffle soft restart into
// another shard, catch-up saves the same header again (a metachain header
// cross-notarized by every shard, or a shard header notarized by the
// metachain) together with the proof that this new assignment received. The
// two proofs certify the same header but carry different signer bitmaps and
// aggregated signatures (observed on the devnet: bitmap 0x0f and 0x07 for one
// metachain header). The window must not treat the second valid proof as a
// conflicting record, revoke its continuity witness and refuse the next shuffle.

// Shuffle paths of the failed devnet validators: shard to shard (validator4,
// 16, 17), shard to metachain (validator2, 14) and metachain to shard
// (validator5, 12), each followed by catch-up and the next shuffle restart.
func TestClaudeExt4ShuffleCatchUpEquivalentProofKeepsContinuity(t *testing.T) {
	for _, tc := range []struct {
		name string
		// The header held from the first assignment and saved again in the
		// next one, with a proof from a different signer set.
		shared func(t *testing.T) claudeExt4Header
	}{
		{"shard_to_shard_cross_notarized_meta_header", func(t *testing.T) claudeExt4Header { return claudeExt4Meta(t, 643) }},
		{"shard_to_meta_notarized_shard_header", func(t *testing.T) claudeExt4Header { return claudeExt4Shard(t, 0, 643) }},
		{"meta_to_shard_own_meta_header", func(t *testing.T) claudeExt4Header { return claudeExt4Meta(t, 643) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			n, err := claudeExt4Open(t, dir, true)
			require.NoError(t, err)
			shared := tc.shared(t)
			first := claudeExt4Proof(t, shared, 0x0f)
			// First assignment: the header and the proof it received.
			n.save(shared, first)
			n.save(claudeExt4Shard(t, 2, 640), claudeExt4Proof(t, claudeExt4Shard(t, 2, 640), 0x0f))
			n.requireHealthy(shared, first)

			// Shuffle soft restart into the next assignment, then catch-up
			// saves the same header with the proof received there.
			n, err = n.softRestart()
			require.NoError(t, err)
			second := claudeExt4Proof(t, shared, 0x07)
			require.NotEqual(t, first, second)
			n.save(shared, second)
			n.save(claudeExt4Shard(t, 1, 644), claudeExt4Proof(t, claudeExt4Shard(t, 1, 644), 0x07))

			// The next shuffle restart is admitted (the devnet refusal was
			// "native history continuity is unproved") and serves the proof.
			n, err = n.softRestart()
			require.NoError(t, err)
			n.requireHealthy(shared, first)
			n.save(shared, claudeExt4Proof(t, shared, 0x0b))
			n.requireHealthy(shared, first)
			n.close()
		})
	}
}

// Genuine conflicts keep the fail-stop: a record whose bytes are bound to the
// identity (an execution result, or a proof of other coordinates) revokes
// continuity and the next restart refuses with errNativeWindowContinuity.
func TestClaudeExt4GenuineConflictStillRevokesAndRefusesRestart(t *testing.T) {
	mar := &marshal.GogoProtoMarshalizer{}
	result := claudeExt4Result
	for _, tc := range []struct {
		name     string
		conflict func(t *testing.T, n *claudeExt4Node, h claudeExt4Header)
	}{
		{"execution_result_bytes_differ", func(t *testing.T, n *claudeExt4Node, h claudeExt4Header) {
			n.observe(dataRetriever.ExecutionResultsUnit, h.header, h.hash, result(t, h, 1))
			require.NoError(t, n.e.windowFault)
			n.observe(dataRetriever.ExecutionResultsUnit, h.header, h.hash, result(t, h, 2))
		}},
		{"proof_of_other_coordinates_in_store", func(t *testing.T, n *claudeExt4Node, h claudeExt4Header) {
			n.observe(dataRetriever.ProofsUnit, h.header, h.hash, claudeExt4Proof(t, h, 0x0f))
			require.NoError(t, n.e.windowFault)
			// Tamper with the retained proof's coordinates on disk; a valid
			// proof of h must not be accepted as the same record.
			key := nativeWindowKey(dataRetriever.ProofsUnit, h.hash)
			value, err := n.e.windowStore.db.Get(key, nil)
			require.NoError(t, err)
			other := &block.HeaderProof{}
			require.NoError(t, mar.Unmarshal(other, value[nativeWindowOriginBytes:]))
			other.HeaderRound++
			raw, err := mar.Marshal(other)
			require.NoError(t, err)
			require.NoError(t, n.e.windowStore.db.Put(key, nativeWindowValue(nativeWindowDecodeOrigin(value), raw), nil))
			n.observe(dataRetriever.ProofsUnit, h.header, h.hash, claudeExt4Proof(t, h, 0x07))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			n, err := claudeExt4Open(t, dir, true)
			require.NoError(t, err)
			h := claudeExt4Shard(t, 1, 700)
			n.observe(dataRetriever.BlockHeaderUnit, h.header, h.hash, h.raw)
			tc.conflict(t, n, h)
			require.Error(t, n.e.windowFault)
			require.True(t, n.e.windowRevoked)
			witness, err := n.e.windowStore.db.Get(nativeWindowContinuityKey, nil)
			require.NoError(t, err)
			require.Empty(t, witness)
			_, err = n.softRestart()
			require.ErrorIs(t, err, errNativeWindowContinuity)
		})
	}
}

// An ACK-retained proof and the window's proof of the same header can come
// from different signer sets; each owner keeps its first copy and the
// install-time cross-check still admits the restart.
func TestClaudeExt4AckAndWindowEquivalentProofsAdmitRestart(t *testing.T) {
	dir := t.TempDir()
	n, err := claudeExt4Open(t, dir, true)
	require.NoError(t, err)
	h := claudeExt4Meta(t, 900)
	consumer := n.e.hasher.Compute("claude ext4 independent ACK consumer")
	ackProof := claudeExt4Proof(t, h, 0x0f)
	require.NoError(t, n.e.RetainNativeRecord(dataRetriever.MetaBlockUnit, core.MetachainShardId, h.header.GetEpoch(), h.hash, h.raw, consumer))
	require.NoError(t, n.e.RetainNativeRecord(dataRetriever.ProofsUnit, core.MetachainShardId, h.header.GetEpoch(), h.hash, ackProof, consumer))
	// The window capture of the same header carries another valid proof.
	n.save(h, claudeExt4Proof(t, h, 0x07))
	require.NoError(t, n.e.windowFault)
	// A second ACK retention with yet another signer set is the same record.
	require.NoError(t, n.e.RetainNativeRecord(dataRetriever.ProofsUnit, core.MetachainShardId, h.header.GetEpoch(), h.hash, claudeExt4Proof(t, h, 0x0b), consumer))
	got, err := n.e.retention.read(dataRetriever.ProofsUnit, 0, h.hash)
	require.NoError(t, err)
	require.Equal(t, ackProof, got)
	n, err = n.softRestart()
	require.NoError(t, err)
	require.NoError(t, n.e.windowFault)
	n.close()
}
