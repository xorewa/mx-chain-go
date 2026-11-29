package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Owner entry 67: "both records jointly form one authenticated
// acknowledgement". A shard's two acknowledgement items, each canonically
// final, but final in DIFFERENT executed headers of that shard under the same
// metachain block, are not one acknowledgement: the shard is not credited and
// nothing is written. The same two items final in ONE executed header —
// either of the two — are credited. The evidence of every item here is real
// and verifies; no commitment is false. The carrying header of the shard has
// two execution results, one per executed header, as a header carries them.
func TestQualSP238AcknowledgementItemsOfTwoExecutedHeadersAreNotJoint(t *testing.T) {
	type world struct {
		c             *sp238Chain
		s             *sp232Shard
		first, second []byte // hashes of the two executed headers
		ack, state    [2]canonicalResultWitness
		ackKey, stKey []byte
	}
	build := func() *world {
		c := sp238ChainNew(t)
		require.NoError(t, c.records.create(c.tr))
		_, err := c.meta.store.Commit()
		require.NoError(t, err)
		c.ready()
		output := &vmcommon.VMOutput{}
		_, err = c.origin.Replicate(output, c.token, sp279Total(sp238BootstrapPrice, 3))
		require.NoError(t, err)
		_, err = c.meta.store.Commit()
		require.NoError(t, err)
		c.presenter, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: c.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{},
			Hasher: c.meta.hasher, RecordBytes: 4096, Shards: 3, Host: c.meta.host})
		require.NoError(t, err)
		require.NoError(t, c.presenter.SetPhase(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, c.phase, c.origin))

		s := c.shards[0]
		if len(s.value(core.SystemAccountAddress, shardMemberKey(c.token))) == 0 {
			qualRecordPut(t, s.store, shardMemberKey(c.token), []byte{1})
		}
		require.NoError(t, c.deliver(0, output.OutputAccounts[string(registryDeltaSystemAddress(0))].OutputTransfers[0]))
		w := &world{c: c, s: s, ackKey: append([]byte(convergenceAckPrefix), qualA38Hash(c.binding)...),
			stKey: append([]byte(bootstrapStateAckPrefix), qualA38Hash(c.binding)...)}

		// The first executed header: both items are in its state.
		s.settle()
		f := s.f
		firstRaw := bytes.Clone(f.w.Account.ExecutedHeader)
		w.first = f.hash(firstRaw)
		firstHeader := &block.HeaderV3{}
		require.NoError(t, f.r.codec.marshaller.Unmarshal(firstHeader, firstRaw))
		carrying := &block.HeaderV3{}
		require.NoError(t, f.r.codec.marshaller.Unmarshal(carrying, f.w.Account.Header))
		require.Len(t, carrying.ExecutionResults, 1)
		firstResult := carrying.ExecutionResults[0]
		w.ack[0], w.state[0] = s.witness(w.ackKey), s.witness(w.stKey)

		// The second executed header of the same shard: a later block that
		// changed something else. Both items are still in its state.
		qualRecordPut(t, s.store, []byte("DRWA@an-unrelated-later-item"), []byte{7})
		root := s.commit()
		s.nonce++
		second := &block.HeaderV3{Nonce: s.nonce, Round: 22, Epoch: 3, ShardID: s.id, ChainID: []byte("unit-chain")}
		f.w.Account.ExecutedHeader = f.encode(t, second)
		w.second = f.hash(f.w.Account.ExecutedHeader)
		require.NotEqual(t, w.first, w.second)
		require.NotEqual(t, firstResult.BaseExecutionResult.RootHash, root)
		// One carrying header with both execution results, settled below the
		// same consuming metachain block.
		both := &block.HeaderV3{Nonce: 15, Round: 25, Epoch: 4, ShardID: s.id, ChainID: []byte("unit-chain"),
			ExecutionResults: []*block.ExecutionResult{firstResult, {BaseExecutionResult: &block.BaseExecutionResult{
				HeaderHash: w.second, HeaderNonce: s.nonce, HeaderRound: 22, HeaderEpoch: 3, RootHash: root}}}}
		f.w.Account.Header = f.encode(t, both)
		f.w.HeaderProof = f.proof(t, both, f.w.Account.Header)
		f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
		// The metachain block names both executed headers of the shard.
		require.Len(t, f.metas[0].ShardInfo, 1)
		later := f.metas[0].ShardInfo[0]
		later.HeaderHash, later.Nonce, later.Round = w.second, s.nonce, 22
		f.metas[0].ShardInfo = append(f.metas[0].ShardInfo, later)
		f.rechain(t)
		w.ack[1], w.state[1] = s.witness(w.ackKey), s.witness(w.stKey)
		// The first header's witnesses under the same carrying header and
		// metachain chain: their account and data proofs are those of the
		// first header's root.
		for _, old := range []*canonicalResultWitness{&w.ack[0], &w.state[0]} {
			account := old.Account
			*old = cloneCanonicalResultWitness(f.w)
			account.Header = bytes.Clone(f.w.Account.Header)
			account.ExecutedHeader = bytes.Clone(firstRaw)
			old.Account = account
		}
		c.meta.block.hash, c.meta.block.header = f.bHash, f.w.Consumer
		return w
	}
	present := func(w *world, ackOf, stateOf int) error {
		c, s := w.c, w.s
		h := qualA38Hash
		typeKey := append([]byte(adminTokenKeyPrefix), c.token...)
		ids, err := c.readiness.Effects(c.token)
		require.NoError(t, err)
		var applied [][]byte
		for _, id := range ids {
			key, value, appliedErr := s.function.AppliedLeg(id)
			require.NoError(t, appliedErr)
			applied = append(applied, key, value)
		}
		extra := [][]byte{sp223Evidence(t, w.state[stateOf]), h(qualRecordFrame(typeKey, s.value(core.SystemAccountAddress, typeKey))), {0},
			qualRecordFrame(applied...), h(qualRecordFrame(shardMemberKey(c.token), []byte{1}))}
		origin := [2][]byte{w.first, w.second}[ackOf]
		return c.acknowledge(0, origin, sp223Evidence(t, w.ack[ackOf]), extra)
	}
	credited := func(w *world) int {
		_, n := w.c.status()
		return n
	}

	w := build()
	root, _ := qualSP224State(t, w.c.meta.store)
	for _, mixed := range [][2]int{{0, 1}, {1, 0}} {
		err := present(w, mixed[0], mixed[1])
		require.ErrorIs(t, err, ErrBootstrapState, "acknowledgement item of header %d, state item of header %d", mixed[0], mixed[1])
		require.NoError(t, w.c.meta.store.RevertToSnapshot(0))
		after, _ := qualSP224State(t, w.c.meta.store)
		require.Equal(t, root, after, "nothing is written")
		require.Equal(t, 0, credited(w))
	}
	// Both items of the second executed header: one acknowledgement.
	require.NoError(t, present(w, 1, 1))
	_, err := w.c.meta.store.Commit()
	require.NoError(t, err)
	require.Equal(t, 1, credited(w))

	// And, in a world of its own, both items of the first executed header:
	// the first header's evidence is as good as the second's.
	other := build()
	require.NoError(t, present(other, 0, 0))
	_, err = other.c.meta.store.Commit()
	require.NoError(t, err)
	require.Equal(t, 1, credited(other))
}
