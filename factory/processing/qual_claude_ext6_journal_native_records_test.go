package processing

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// EXT-6 sweep, sites 1 and 2 (RED until the journal redesign): the
// registration ACK journal and the ACK anchor keep raw native records under
// the 8 KiB journal frame (drwaRegistrationAckRetention.go:80,
// drwaRegistrationAckAnchorRetention.go:72, whole journal
// drwaFinalityEvidenceRetention.go:104/:263). A valid native metablock is
// 11783 bytes (run d, epoch 7, nonce 501; testdata/ext6). Site 1 is reached
// from CommitBlockProposalState (shardblockProposal.go:494-499) through
// PrepareRegistrationApplicationCommit -> holdPendingItem, so a refusal
// there fails the executed block's state commit.
func qualExt6LargeMeta(t *testing.T) ([]byte, []byte, data7) {
	raw, err := os.ReadFile(filepath.Join("testdata", "ext6", "meta_epoch7_nonce501.bin"))
	require.NoError(t, err)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	header, err := process.UnmarshalHeader(core.MetachainShardId, mar, raw)
	require.NoError(t, err)
	return raw, hasher.Compute(string(raw)), data7{epoch: header.GetEpoch(), nonce: header.GetNonce(), round: header.GetRound()}
}

type data7 struct {
	epoch        uint32
	nonce, round uint64
}

func TestQualClaudeExt6RegistrationAckJournalKeepsLargeNativeRecord(t *testing.T) {
	raw, hash, h := qualExt6LargeMeta(t)
	hasher := blake2b.NewBlake2b()
	// Production layout: classified roles always install the separate
	// native history (drwaNativeWindowInstall.go); the legacy frame is
	// covered by TestQualClaudeExt6LegacyFrameUnchanged.
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	pins := n.e.retention
	leg := drwa.RegistrationAckReferenceSnapshot{Consumer: hasher.Compute("local LEG reference fixture"), Token: []byte("local token metadata"),
		Effect: hasher.Compute("local effect fixture"), Outcome: hasher.Compute("local outcome fixture")}
	err = pins.retainRegistrationAck(leg, []drwa.RegistrationAckRecordSnapshot{
		{Unit: dataRetriever.MetaBlockUnit, Hash: hash, Shard: core.MetachainShardId, Epoch: h.epoch, Record: raw}})
	require.NoError(t, err, "a valid native record larger than the 8 KiB journal frame must be retainable")
}

func TestQualClaudeExt6RegistrationAckAnchorKeepsLargeNativeMetablock(t *testing.T) {
	raw, hash, h := qualExt6LargeMeta(t)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	n, err := ext6Open(t, t.TempDir(), true, ext6Selection(ext6TestAckBytes, ext6TestAckEntries))
	require.NoError(t, err)
	pins := n.e.retention
	ref := drwa.RegistrationAckAnchorSnapshot{Nonce: h.nonce, Hash: hash, Root: hasher.Compute("local native record root fixture")}
	result := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderNonce: h.nonce, HeaderEpoch: h.epoch, HeaderRound: h.round, RootHash: ref.Root}}}
	resultRaw, err := mar.Marshal(result)
	require.NoError(t, err)
	source := n.e
	_ = pins
	err = source.retainRegistrationAnchorRecords(ref, []drwa.RegistrationAckRecordSnapshot{
		{Unit: dataRetriever.MetaBlockUnit, Hash: hash, Shard: core.MetachainShardId, Epoch: h.epoch, Record: raw},
		{Unit: dataRetriever.ExecutionResultsUnit, Hash: hash, Shard: core.MetachainShardId, Epoch: h.epoch, Record: resultRaw},
	})
	require.NoError(t, err, "a valid native metablock larger than the 8 KiB journal frame must be retainable as the ACK anchor")
}
