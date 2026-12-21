package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// EXT-6 red→green for sites 1, 2 and 5 in the production layout (the
// separate native history installed with the run's admitted selection and no
// ACK bound selected). This file uses only identifiers that exist on the
// base 36838c3c, so it runs unchanged there (red) and here (green).
func ext6RedNode(t *testing.T) *drwaFinalityEvidence {
	dir := t.TempDir()
	chain := dataRetriever.NewChainStorer()
	t.Cleanup(func() { _ = chain.CloseAll() })
	hasher := blake2b.NewBlake2b()
	p, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, true)
	require.NoError(t, err)
	e := &drwaFinalityEvidence{storage: chain, retention: p, hasher: hasher, marshaller: &marshal.GogoProtoMarshalizer{},
		windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags(), history: &nativeAcceptedHistory{shard: core.MetachainShardId}}
	e.nativeHistorySelection.Bytes, e.nativeHistorySelection.Entries = 8388608, 32768
	require.NoError(t, e.installNativeWindow(&config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir}, qualEvidenceDBConfig().MaxOpenFiles))
	return e
}

// Site 1: a hold above the ACK bound is a capacity refusal (the prepare path
// then continues the block), never the journal's non-capacity refusal that
// stalls shard execution.
func TestQualClaudeExt6RedAckHoldIsCapacity(t *testing.T) {
	e := ext6RedNode(t)
	raw, hash, h := qualExt6LargeMeta(t)
	err := e.retention.retainRegistrationAck(ext6RedLeg("large"), []drwa.RegistrationAckRecordSnapshot{
		{Unit: dataRetriever.MetaBlockUnit, Hash: hash, Shard: core.MetachainShardId, Epoch: h.epoch, Record: raw}})
	require.ErrorIs(t, err, errNativeWindowCapacity)
	hasher := blake2b.NewBlake2b()
	var moderate []drwa.RegistrationAckRecordSnapshot
	for i := 0; i < 8; i++ {
		node := make([]byte, 1800)
		for j := range node {
			node[j] = byte(i + j)
		}
		moderate = append(moderate, drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.UserAccountsUnit, Epoch: 7, Hash: hasher.Compute(string(node)), Record: node})
	}
	require.ErrorIs(t, e.retention.retainRegistrationAck(ext6RedLeg("moderate"), moderate), errNativeWindowCapacity)
}

// Site 2: the same for the ACK anchor.
func TestQualClaudeExt6RedAnchorIsCapacity(t *testing.T) {
	e := ext6RedNode(t)
	raw, hash, h := qualExt6LargeMeta(t)
	root := blake2b.NewBlake2b().Compute("ext6 red anchor root")
	resultRaw, err := e.marshaller.Marshal(&block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderNonce: h.nonce, HeaderEpoch: h.epoch, HeaderRound: h.round, RootHash: root}}})
	require.NoError(t, err)
	err = e.retainRegistrationAnchorRecords(drwa.RegistrationAckAnchorSnapshot{Nonce: h.nonce, Hash: hash, Root: root}, []drwa.RegistrationAckRecordSnapshot{
		{Unit: dataRetriever.MetaBlockUnit, Hash: hash, Shard: core.MetachainShardId, Epoch: h.epoch, Record: raw},
		{Unit: dataRetriever.ExecutionResultsUnit, Hash: hash, Shard: core.MetachainShardId, Epoch: h.epoch, Record: resultRaw}})
	require.ErrorIs(t, err, errNativeWindowCapacity)
}

// Site 5: the registry archive keeps the exact 11783-byte record in the
// shared history; it is not a non-confined journal fault (node stop).
func TestQualClaudeExt6RedRegistryArchiveKeepsLargeRecord(t *testing.T) {
	e := ext6RedNode(t)
	raw, hash, h := qualExt6LargeMeta(t)
	err := e.retention.archiveSeparateWindowOrigins([]finalityEvidencePin{
		{Unit: dataRetriever.MetaBlockUnit, Hash: hash, Epoch: h.epoch, Record: raw, Consumers: [][]byte{e.registryConsumer(hash)}}})
	require.NoError(t, err)
	got, err := e.retention.read(dataRetriever.MetaBlockUnit, 0, hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
}

func ext6RedLeg(name string) drwa.RegistrationAckReferenceSnapshot {
	h := blake2b.NewBlake2b()
	return drwa.RegistrationAckReferenceSnapshot{Consumer: h.Compute("ext6 red leg " + name), Token: []byte("EXT6RED-" + name),
		Effect: h.Compute("ext6 red effect " + name), Outcome: h.Compute("ext6 red outcome " + name)}
}
