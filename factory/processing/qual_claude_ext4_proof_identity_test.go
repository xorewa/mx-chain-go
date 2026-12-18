package processing

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestClaudeExt4SameNativeRecord(t *testing.T) {
	mar := &marshal.GogoProtoMarshalizer{}
	h := claudeExt4Meta(t, 10)
	a, b := claudeExt4Proof(t, h, 0x0f), claudeExt4Proof(t, h, 0x07)
	require.True(t, sameNativeRecord(nil, dataRetriever.ProofsUnit, a, a))
	require.True(t, sameNativeRecord(mar, dataRetriever.ProofsUnit, a, b))
	require.False(t, sameNativeRecord(nil, dataRetriever.ProofsUnit, a, b), "no native decoder: bytes only")
	require.False(t, sameNativeRecord(mar, dataRetriever.MetaBlockUnit, a, b), "only proofs have several encodings")
	require.False(t, sameNativeRecord(mar, dataRetriever.ExecutionResultsUnit, a, b))
	require.False(t, sameNativeRecord(mar, dataRetriever.ProofsUnit, []byte{0xff}, b))
	require.False(t, sameNativeRecord(mar, dataRetriever.ProofsUnit, a, []byte{0xff}))
	mutate := func(change func(*block.HeaderProof)) []byte {
		p := &block.HeaderProof{}
		require.NoError(t, mar.Unmarshal(p, b))
		change(p)
		raw, err := mar.Marshal(p)
		require.NoError(t, err)
		return raw
	}
	for name, change := range map[string]func(*block.HeaderProof){
		"hash":           func(p *block.HeaderProof) { p.HeaderHash = bytes.Repeat([]byte{1}, 32) },
		"epoch":          func(p *block.HeaderProof) { p.HeaderEpoch++ },
		"nonce":          func(p *block.HeaderProof) { p.HeaderNonce++ },
		"shard":          func(p *block.HeaderProof) { p.HeaderShardId = 1 },
		"round":          func(p *block.HeaderProof) { p.HeaderRound++ },
		"start_of_epoch": func(p *block.HeaderProof) { p.IsStartOfEpoch = !p.IsStartOfEpoch },
		"no_bitmap":      func(p *block.HeaderProof) { p.PubKeysBitmap = nil },
		"no_signature":   func(p *block.HeaderProof) { p.AggregatedSignature = nil },
	} {
		other := mutate(change)
		require.False(t, sameNativeRecord(mar, dataRetriever.ProofsUnit, a, other), name)
		require.False(t, sameNativeRecord(mar, dataRetriever.ProofsUnit, other, a), name)
	}
	empty := mutate(func(p *block.HeaderProof) { p.HeaderHash = nil })
	require.False(t, sameNativeRecord(mar, dataRetriever.ProofsUnit, empty, mutate(func(p *block.HeaderProof) {
		p.HeaderHash = nil
		p.PubKeysBitmap = []byte{0x0b}
	})), "a proof must name its header")
}

// The ACK journal adds an equivalent proof after the window captured one,
// and the registry archive and registration ACK owners meet one too.
func TestClaudeExt4EquivalentProofAcrossAckOwners(t *testing.T) {
	dir := t.TempDir()
	n, err := claudeExt4Open(t, dir, true)
	require.NoError(t, err)
	defer n.close()
	h := claudeExt4Shard(t, 0, 50)
	windowProof := claudeExt4Proof(t, h, 0x0f)
	n.save(h, windowProof)
	require.NoError(t, n.e.windowFault)
	// ACK persist cross-checks the new entry against the window copy.
	consumer := n.e.hasher.Compute("claude ext4 ACK consumer")
	ackProof := claudeExt4Proof(t, h, 0x07)
	require.NoError(t, n.e.RetainNativeRecord(dataRetriever.ProofsUnit, 0, h.header.GetEpoch(), h.hash, ackProof, consumer))
	got, err := n.e.retention.read(dataRetriever.ProofsUnit, 0, h.hash)
	require.NoError(t, err)
	require.Equal(t, ackProof, got)

	// Registry archive of the window records meets the ACK proof.
	records, err := n.e.windowStore.records(h.hash)
	require.NoError(t, err)
	var archived []finalityEvidencePin
	for _, item := range records {
		item.Consumers = [][]byte{n.e.registryConsumer(h.hash)}
		archived = append(archived, item)
	}
	require.NoError(t, n.e.retention.archiveSeparateWindowOrigins(archived))
	at, found := n.e.retention.position(dataRetriever.ProofsUnit, h.hash)
	require.True(t, found)
	require.Equal(t, ackProof, n.e.retention.entries[at].Record, "the ACK keeps its retained copy")
	require.ElementsMatch(t, [][]byte{consumer, n.e.registryConsumer(h.hash)}, n.e.retention.entries[at].Consumers)
	conflicting := archived
	for i := range conflicting {
		if conflicting[i].Unit == dataRetriever.ProofsUnit {
			p := &block.HeaderProof{}
			require.NoError(t, n.e.marshaller.Unmarshal(p, conflicting[i].Record))
			p.HeaderRound++
			conflicting[i].Record, err = n.e.marshaller.Marshal(p)
			require.NoError(t, err)
		}
	}
	require.ErrorIs(t, n.e.retention.archiveSeparateWindowOrigins(conflicting), drwa.ErrFinalityImport)

	// A registration ACK record set carrying a third equivalent proof.
	other := claudeExt4Shard(t, 0, 51)
	n.save(other, claudeExt4Proof(t, other, 0x0f))
	ref := drwa.RegistrationAckReferenceSnapshot{Consumer: n.e.hasher.Compute("claude ext4 registration consumer"), Token: []byte("claude ext4 token"),
		Effect: n.e.hasher.Compute("claude ext4 effect"), Outcome: n.e.hasher.Compute("claude ext4 outcome")}
	require.NoError(t, n.e.RetainNativeRecord(dataRetriever.ProofsUnit, 0, other.header.GetEpoch(), other.hash, claudeExt4Proof(t, other, 0x0f), consumer))
	snapshot := []drwa.RegistrationAckRecordSnapshot{{Unit: dataRetriever.ProofsUnit, Shard: 0, Epoch: other.header.GetEpoch(), Hash: other.hash,
		Record: claudeExt4Proof(t, other, 0x0b)}}
	require.NoError(t, n.e.retention.retainRegistrationAck(ref, snapshot), "an equivalent proof of an ACK-held entry is the same record")
	at, found = n.e.retention.position(dataRetriever.ProofsUnit, other.hash)
	require.True(t, found)
	require.Equal(t, claudeExt4Proof(t, other, 0x0f), n.e.retention.entries[at].Record)
	fresh := claudeExt4Shard(t, 0, 52)
	n.save(fresh, claudeExt4Proof(t, fresh, 0x0f))
	require.NoError(t, n.e.retention.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{{Unit: dataRetriever.ProofsUnit, Shard: 0,
		Epoch: fresh.header.GetEpoch(), Hash: fresh.hash, Record: claudeExt4Proof(t, fresh, 0x0b)}}))
	require.NoError(t, n.e.retention.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{{Unit: dataRetriever.ProofsUnit, Shard: 0,
		Epoch: fresh.header.GetEpoch(), Hash: fresh.hash, Record: claudeExt4Proof(t, fresh, 0x07)}}), "an equivalent proof is the same record")
	bad := &block.HeaderProof{}
	require.NoError(t, n.e.marshaller.Unmarshal(bad, claudeExt4Proof(t, fresh, 0x07)))
	bad.HeaderNonce++
	badRaw, err := n.e.marshaller.Marshal(bad)
	require.NoError(t, err)
	require.ErrorIs(t, n.e.retention.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{{Unit: dataRetriever.ProofsUnit, Shard: 0,
		Epoch: fresh.header.GetEpoch(), Hash: fresh.hash, Record: badRaw}}), drwa.ErrFinalityImport)
}
