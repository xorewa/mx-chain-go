package processing

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// EXT-4 node fixture: real ACK journal and separate native history stores
// under one persisted original database path, reopened as a shuffle soft
// restart does, with the process/block capture-and-fault sequence.

type claudeExt4Node struct {
	t       *testing.T
	dir     string
	chain   *dataRetriever.ChainStorer
	e       *drwaFinalityEvidence
	startup *config.DRWAInitialProgrammeStartup
	entries int
}

func claudeExt4Open(t *testing.T, dir string, fresh bool) (*claudeExt4Node, error) {
	t.Helper()
	return claudeExt4OpenEntries(t, dir, fresh, 4096)
}

func claudeExt4OpenEntries(t *testing.T, dir string, fresh bool, entries int) (*claudeExt4Node, error) {
	t.Helper()
	return claudeExt4OpenEntriesWith(t, dir, fresh, entries, nil)
}

// claudeExt4OpenEntriesWith lets a test wire node owners before installation.
func claudeExt4OpenEntriesWith(t *testing.T, dir string, fresh bool, entries int, wire func(*drwaFinalityEvidence)) (*claudeExt4Node, error) {
	t.Helper()
	chain := dataRetriever.NewChainStorer()
	hasher := blake2b.NewBlake2b()
	p, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 8192}, fresh)
	require.NoError(t, err)
	n := &claudeExt4Node{t: t, dir: dir, chain: chain, entries: entries,
		e: &drwaFinalityEvidence{storage: chain, retention: p, hasher: hasher, marshaller: &marshal.GogoProtoMarshalizer{},
			windowValidity: 596000, windowTimeFlags: qualWindowTimeFlags(),
			nativeHistorySelection: config.DRWANativeHistoryLimits{Bytes: 1 << 20, Entries: entries}},
		startup: &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: dir, Persisted: !fresh},
	}
	if wire != nil {
		wire(n.e)
	}
	if err = n.e.installNativeWindow(n.startup, qualEvidenceDBConfig().MaxOpenFiles); err != nil {
		require.NoError(t, chain.CloseAll())
		return nil, err
	}
	return n, nil
}

// softRestart closes every store as the shuffle-out does and reopens the
// persisted node; the returned error is the startup refusal, if any.
func (n *claudeExt4Node) softRestart() (*claudeExt4Node, error) {
	require.NoError(n.t, n.chain.CloseAll())
	return claudeExt4OpenEntries(n.t, n.dir, false, n.entries)
}

func (n *claudeExt4Node) close() {
	require.NoError(n.t, n.chain.CloseAll())
}

// observe follows process/block observeNativeWindow: a refused capture is
// recorded as a native-window fault and the native writer continues.
func (n *claudeExt4Node) observe(unit dataRetriever.UnitType, header data.HeaderHandler, hash, raw []byte) {
	if err := n.e.PinNativeWindowRecord(unit, header, hash, raw, nil, nil); err != nil {
		n.e.RecordNativeWindowFault(err)
	}
}

type claudeExt4Header struct {
	header data.HeaderHandler
	hash   []byte
	raw    []byte
}

func claudeExt4Make(t *testing.T, header data.HeaderHandler) claudeExt4Header {
	t.Helper()
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	raw, err := mar.Marshal(header)
	require.NoError(t, err)
	return claudeExt4Header{header: header, hash: hasher.Compute(string(raw)), raw: raw}
}

func claudeExt4Meta(t *testing.T, nonce uint64) claudeExt4Header {
	return claudeExt4Make(t, &block.MetaBlockV3{Nonce: nonce, Round: nonce + 1, Epoch: 7, TimestampMs: 1797485050000 + nonce*600,
		LastExecutionResult: &block.MetaExecutionResultInfo{}})
}

func claudeExt4Shard(t *testing.T, shard uint32, nonce uint64) claudeExt4Header {
	return claudeExt4Make(t, &block.HeaderV3{ShardID: shard, Nonce: nonce, Round: nonce + 1, Epoch: 7, TimestampMs: 1797485050000 + nonce*600,
		LastExecutionResult: &block.ExecutionResultInfo{}})
}

// proof is one valid-shaped consensus proof of h. Different signer sets give
// different bitmaps and aggregated signatures for the same coordinates.
func claudeExt4Proof(t *testing.T, h claudeExt4Header, bitmap byte) []byte {
	t.Helper()
	signature := bytes.Repeat([]byte{bitmap}, 48)
	raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&block.HeaderProof{
		PubKeysBitmap: []byte{bitmap}, AggregatedSignature: signature, HeaderHash: h.hash,
		HeaderEpoch: h.header.GetEpoch(), HeaderNonce: h.header.GetNonce(), HeaderShardId: h.header.GetShardID(),
		HeaderRound: h.header.GetRound(), IsStartOfEpoch: h.header.IsStartOfEpochBlock(),
	})
	require.NoError(t, err)
	return raw
}

func claudeExt4Unit(h claudeExt4Header) dataRetriever.UnitType {
	return windowHeaderUnit(h.header.GetShardID())
}

func (n *claudeExt4Node) save(h claudeExt4Header, proof []byte) {
	n.observe(claudeExt4Unit(h), h.header, h.hash, h.raw)
	n.observe(dataRetriever.ProofsUnit, h.header, h.hash, proof)
}

func (n *claudeExt4Node) requireHealthy(h claudeExt4Header, retainedProof []byte) {
	n.t.Helper()
	require.NoError(n.t, n.e.windowFault)
	require.False(n.t, n.e.windowRevoked)
	witness, err := n.e.windowStore.db.Get(nativeWindowContinuityKey, nil)
	require.NoError(n.t, err)
	require.NotEmpty(n.t, witness, "continuity witness must not be revoked")
	got, err := n.e.windowStore.read(dataRetriever.ProofsUnit, h.hash, nil)
	require.NoError(n.t, err)
	require.Equal(n.t, retainedProof, got, "the first retained native proof is kept")
	proof, err := n.e.Proof(h.header.GetShardID(), h.hash)
	require.NoError(n.t, err)
	require.Equal(n.t, h.hash, proof.GetHeaderHash())
}

func claudeExt4Result(t *testing.T, h claudeExt4Header, gas uint64) []byte {
	t.Helper()
	raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: h.hash, HeaderNonce: h.header.GetNonce(), HeaderRound: h.header.GetRound(), HeaderEpoch: h.header.GetEpoch(), GasUsed: gas}})
	require.NoError(t, err)
	return raw
}
