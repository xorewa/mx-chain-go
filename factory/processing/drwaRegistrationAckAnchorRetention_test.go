package processing

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

func TestRegistrationAckAnchorNativeRecordsAndLastUse(t *testing.T) {
	hash := blake2b.NewBlake2b()
	mar := &marshal.GogoProtoMarshalizer{}
	dir := t.TempDir()
	chain := dataRetriever.NewChainStorer()
	pins, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	fixture := func(nonce uint64) (drwa.RegistrationAckAnchorSnapshot, []drwa.RegistrationAckRecordSnapshot) {
		h := &block.MetaBlockV3{Epoch: 1, Nonce: nonce, Round: nonce + 10, LastExecutionResult: &block.MetaExecutionResultInfo{}}
		raw, err := mar.Marshal(h)
		require.NoError(t, err)
		ref := drwa.RegistrationAckAnchorSnapshot{Nonce: nonce, Hash: hash.Compute(string(raw)), Root: hash.Compute("local native record root fixture")}
		result := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: ref.Hash, HeaderNonce: nonce, HeaderEpoch: h.Epoch, HeaderRound: h.Round, RootHash: ref.Root,
		}}}
		resultRaw, err := mar.Marshal(result)
		require.NoError(t, err)
		return ref, []drwa.RegistrationAckRecordSnapshot{
			{Unit: dataRetriever.MetaBlockUnit, Hash: ref.Hash, Shard: core.MetachainShardId, Epoch: h.Epoch, Record: raw},
			{Unit: dataRetriever.ExecutionResultsUnit, Hash: ref.Hash, Shard: core.MetachainShardId, Epoch: h.Epoch, Record: resultRaw},
		}
	}
	a, old := fixture(20)
	b, next := fixture(21)
	source := &drwaFinalityEvidence{retention: pins, hasher: hash, marshaller: mar}
	for _, record := range old {
		require.NoError(t, source.verifyRetainedWriterRecord(record.Unit, record.Shard, record.Epoch, record.Hash, record.Record))
	}
	require.ErrorIs(t, source.RetainRegistrationAckAnchor(nil), drwa.ErrFinalityImport)
	var unavailable *drwaFinalityEvidence
	require.ErrorIs(t, unavailable.RetainRegistrationAckAnchor(nil), drwa.ErrFinalityImport)
	require.ErrorIs(t, (&drwaFinalityEvidence{}).RetainRegistrationAckAnchor(nil), drwa.ErrFinalityImport)
	require.ErrorIs(t, pins.replaceRegistrationAnchor(a, old[:1]), drwa.ErrFinalityImport)
	require.NoError(t, source.retainRegistrationAnchorRecords(a, old))
	require.NoError(t, source.retainRegistrationAnchorRecords(a, old))
	require.ErrorIs(t, source.retainRegistrationAnchorRecords(a, old[:1]), drwa.ErrFinalityImport)
	wrongPair := append([]drwa.RegistrationAckRecordSnapshot(nil), old...)
	wrongPair[1].Hash = nil
	require.ErrorIs(t, source.retainRegistrationAnchorRecords(a, wrongPair), drwa.ErrFinalityImport)
	require.ErrorIs(t, pins.replaceRegistrationAnchor(a, []drwa.RegistrationAckRecordSnapshot{old[0], old[0]}), drwa.ErrFinalityImport)
	wrong := a
	wrong.Root = hash.Compute("different local root")
	require.ErrorIs(t, pins.replaceRegistrationAnchor(wrong, old), drwa.ErrFinalityImport)
	require.ErrorIs(t, source.retainRegistrationAnchorRecords(wrong, old), drwa.ErrFinalityImport)
	wrong = a
	wrong.Nonce++
	require.ErrorIs(t, source.retainRegistrationAnchorRecords(wrong, old), drwa.ErrFinalityImport)
	// The exact same native record can independently belong to the retained
	// LEG journal. Local fixture metadata exercises storage isolation only;
	// this is not an actual finalized outcome, proof, or ACK.
	leg := drwa.RegistrationAckReferenceSnapshot{Consumer: hash.Compute("local LEG reference fixture"), Token: []byte("local token metadata"), Effect: hash.Compute("local effect fixture"), Outcome: hash.Compute("local outcome fixture")}
	require.NoError(t, pins.retainRegistrationAck(leg, old[:1]))
	require.NoError(t, pins.releaseRegistrationAck(leg.Consumer, leg.Outcome))
	_, err = pins.read(old[0].Unit, old[0].Epoch, old[0].Hash)
	require.NoError(t, err)
	require.NoError(t, pins.retainRegistrationAck(leg, old[:1]))
	other := hash.Compute("independent native reference fixture")
	require.NoError(t, pins.retain(old[0].Unit, old[0].Epoch, old[0].Hash, old[0].Record, other))
	require.NoError(t, pins.release(old[0].Unit, old[0].Hash, other))
	_, err = pins.read(old[0].Unit, old[0].Epoch, old[0].Hash)
	require.NoError(t, err)
	require.NoError(t, pins.retain(old[0].Unit, old[0].Epoch, old[0].Hash, old[0].Record, other))
	require.NoError(t, chain.CloseAll())
	chain = dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, chain.CloseAll()) }()
	pins, err = openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), false)
	require.NoError(t, err)
	for _, record := range old {
		got, err := pins.read(record.Unit, record.Epoch, record.Hash)
		require.NoError(t, err)
		require.Equal(t, record.Record, got)
	}
	source.retention = pins
	previousMax := pins.maxBytes
	pins.maxBytes = 128
	require.ErrorIs(t, source.retainRegistrationAnchorRecords(b, next), drwa.ErrFinalityImport)
	pins.maxBytes = previousMax
	require.Len(t, pins.entries, 2)
	require.NoError(t, source.retainRegistrationAnchorRecords(b, next))
	require.ErrorIs(t, pins.replaceRegistrationAnchor(a, old), drwa.ErrFinalityImport)
	_, err = pins.read(old[1].Unit, old[1].Epoch, old[1].Hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	_, err = pins.read(old[0].Unit, old[0].Epoch, old[0].Hash)
	require.NoError(t, err)
	require.NoError(t, pins.release(old[0].Unit, old[0].Hash, other))
	_, err = pins.read(old[0].Unit, old[0].Epoch, old[0].Hash)
	require.NoError(t, err)
	require.NoError(t, pins.releaseRegistrationAck(leg.Consumer, leg.Outcome))
	_, err = pins.read(old[0].Unit, old[0].Epoch, old[0].Hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	for _, record := range next {
		got, err := pins.read(record.Unit, record.Epoch, record.Hash)
		require.NoError(t, err)
		require.True(t, bytes.Equal(record.Record, got))
	}
	// A truncated durable pair never reopens as a valid anchor.
	invalidRaw, err := json.Marshal(pins.entries[:1])
	require.NoError(t, err)
	require.ErrorIs(t, pins.decode(invalidRaw), drwa.ErrFinalityImport)
	require.Len(t, pins.entries, 2)
	copyEntries := append([]finalityEvidencePin(nil), pins.entries...)
	copyEntries[0].Epoch++
	require.ErrorIs(t, pins.validateRegistrationAnchor(copyEntries), drwa.ErrFinalityImport)
	copyEntries = append([]finalityEvidencePin(nil), pins.entries...)
	copyEntries[0].Unit = dataRetriever.ProofsUnit
	require.ErrorIs(t, pins.validateRegistrationAnchor(copyEntries), drwa.ErrFinalityImport)
	copyEntries = append([]finalityEvidencePin(nil), pins.entries...)
	badAnchor := *copyEntries[0].Anchor
	badAnchor.Root = nil
	copyEntries[0].Anchor = &badAnchor
	require.ErrorIs(t, pins.validateRegistrationAnchor(copyEntries), drwa.ErrFinalityImport)
}
