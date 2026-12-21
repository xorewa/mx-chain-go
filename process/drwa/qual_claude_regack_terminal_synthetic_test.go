package drwa

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Synthetic test only (Claude regack coverage, 254-R4). The metachain side
// below is a labelled synthetic component witness: a local native store holds
// a synthetic admin-history entry, and the unit oracles of canonicalResult_test
// stand in for header proofs. It is not a live metachain read, not an ACK and
// not qualification evidence.
type claudeRegackTerminal struct {
	before  common.BlockInfo
	bRaw    []byte
	ref     RegistrationAckReferenceSnapshot
	actual  nativeRegistrationAppliedSource
	metas   []*block.MetaBlockV3
	hashes  [][]byte
	outcome []byte
}

func (w *claudeRegackWorld) terminal(t *testing.T) *claudeRegackTerminal {
	t.Helper()
	mar, hasher := w.mar, w.owner.args.Hasher
	codec := w.destination.codec
	width := hasher.Size()
	encode := func(v interface{}) []byte {
		raw, err := mar.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	ref := claudeRegackCloneRef(w.ref)
	ref.Leg = 0
	// Synthetic admin-history entry: legs to shards 0, 1, 0; only leg 0 has
	// an applied commitment (the held outcome).
	targets := binary.BigEndian.AppendUint32(nil, 0)
	targets = binary.BigEndian.AppendUint32(targets, 1)
	targets = binary.BigEndian.AppendUint32(targets, 0)
	slots := append(bytes.Clone(ref.Outcome), make([]byte, 2*width)...)
	entry, err := codec.frame(ref.Token, ref.Effect, make([]byte, width), bytes.Repeat([]byte{0x5c}, width), targets, slots)
	require.NoError(t, err)

	meta := qualRegistrationStore(t, 0)
	t.Cleanup(func() { _ = meta.Close() })
	key := adminHistoryEntryKey(ref.Effect)
	qualRecordPut(t, meta, key, entry)
	root, err := meta.Commit()
	require.NoError(t, err)
	args, _ := qualContainmentArgs(t, meta.backing)
	main, err := args.Trie.Recreate(holders.NewDefaultRootHashesHolder(root))
	require.NoError(t, err)
	accountProof, _, err := main.GetProof(core.SystemAccountAddress)
	require.NoError(t, err)
	account, err := meta.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	// The native producer's physical key (upstream GetProofDataTrie order).
	dataProof, err := state.RegistrationDataTrieProof(account.(state.UserAccountHandler).DataTrie().(common.Trie), hasher, key)
	require.NoError(t, err)

	s := &block.MetaBlockV3{Nonce: 11, Round: 21, Epoch: 3, ChainID: []byte("unit-chain")}
	sRaw := encode(s)
	sHash := hasher.Compute(string(sRaw))
	w.source.headers[string(sHash)] = s
	if w.source.proofs == nil {
		w.source.proofs = make(map[string]data.HeaderProofHandler)
	}
	result := &block.BaseExecutionResult{HeaderHash: sHash, HeaderNonce: 11, HeaderRound: 21, HeaderEpoch: 3, RootHash: root}
	// The executed header is the ancestor of h; walking past h without a
	// match reaches it and stops at its nonce.
	w.source.proofs[string(sHash)] = &block.HeaderProof{HeaderHash: bytes.Clone(sHash), HeaderShardId: core.MetachainShardId, HeaderNonce: s.Nonce,
		HeaderRound: s.Round, HeaderEpoch: s.Epoch, AggregatedSignature: []byte("unit proof oracle")}
	h := &block.MetaBlockV3{Nonce: 15, Round: 25, Epoch: 4, ChainID: []byte("unit-chain"), PrevHash: bytes.Clone(sHash),
		ExecutionResults: []*block.MetaExecutionResult{{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: result}}}}
	metas := []*block.MetaBlockV3{h, {Epoch: 4, ChainID: []byte("unit-chain")}, {Epoch: 4, ChainID: []byte("unit-chain")}}
	var hashes [][]byte
	for i, m := range metas {
		if i > 0 {
			m.PrevHash = bytes.Clone(hashes[i-1])
			m.PrevRandSeed = bytes.Clone(metas[i-1].RandSeed)
			m.Nonce = metas[i-1].Nonce + 1
			m.Round = metas[i-1].Round + 1
		}
		raw := encode(m)
		hash := hasher.Compute(string(raw))
		hashes = append(hashes, hash)
		w.source.headers[string(hash)] = m
		w.source.proofs[string(hash)] = &block.HeaderProof{HeaderHash: bytes.Clone(hash), HeaderShardId: core.MetachainShardId, HeaderNonce: m.Nonce,
			HeaderRound: m.Round, HeaderEpoch: m.Epoch, AggregatedSignature: []byte("unit proof oracle")}
	}
	b := &block.HeaderV3{ShardID: 0, Nonce: 100, Round: w.next.Round, Epoch: w.next.Epoch, ChainID: []byte("unit-chain"), LastExecutionResult: &block.ExecutionResultInfo{}, MetaBlockHashes: [][]byte{bytes.Clone(hashes[len(hashes)-1])}}
	bRaw := encode(b)
	return &claudeRegackTerminal{
		before: holders.NewBlockInfo(hasher.Compute(string(bRaw)), b.Nonce, w.laterRoot),
		bRaw:   bRaw, ref: ref, metas: metas, hashes: hashes, outcome: bytes.Clone(ref.Outcome),
		actual: nativeRegistrationAppliedSource{hash: sHash, root: root, value: entry, nonce: s.Nonce, accountProof: accountProof, dataProof: dataProof},
	}
}

func TestQualClaudeRegackSyntheticVerifyCurrentTerminal(t *testing.T) {
	w := newClaudeRegackWorld(t)
	c := w.app()
	x := w.terminal(t)
	require.NoError(t, c.verifyCurrentTerminal(x.before, x.bRaw, x.ref, x.actual))
	refused := func(name string, before common.BlockInfo, bRaw []byte, ref RegistrationAckReferenceSnapshot, actual nativeRegistrationAppliedSource) {
		t.Helper()
		require.ErrorIs(t, c.verifyCurrentTerminal(before, bRaw, ref, actual), ErrRegistrationAckUnavailable, name)
	}

	// The consumer header: undecodable, other shard, other nonce, other hash,
	// no metachain references.
	refused("undecodable consumer", x.before, []byte("synthetic"), x.ref, x.actual)
	other := holders.NewBlockInfo(x.before.GetHash(), x.before.GetNonce()+1, x.before.GetRootHash())
	refused("consumer nonce", other, x.bRaw, x.ref, x.actual)
	other = holders.NewBlockInfo(bytes.Repeat([]byte{1}, 32), x.before.GetNonce(), x.before.GetRootHash())
	refused("consumer hash", other, x.bRaw, x.ref, x.actual)
	for _, b := range []*block.HeaderV3{
		{ShardID: 1, Nonce: 100, Round: 200, Epoch: 4, ChainID: []byte("unit-chain"), LastExecutionResult: &block.ExecutionResultInfo{}, MetaBlockHashes: [][]byte{x.hashes[2]}},
		{ShardID: 0, Nonce: 100, Round: 200, Epoch: 4, ChainID: []byte("unit-chain"), LastExecutionResult: &block.ExecutionResultInfo{}},
	} {
		raw, err := w.mar.Marshal(b)
		require.NoError(t, err)
		refused("consumer content", holders.NewBlockInfo(w.owner.args.Hasher.Compute(string(raw)), 100, nil), raw, x.ref, x.actual)
	}

	// The executed metachain header is unknown, or has another nonce.
	unknown := x.actual
	unknown.hash = bytes.Repeat([]byte{2}, 32)
	refused("unknown executed header", x.before, x.bRaw, x.ref, unknown)
	nonce := x.actual
	nonce.nonce++
	refused("executed nonce", x.before, x.bRaw, x.ref, nonce)

	// The proof reader cannot be built.
	depth := w.owner.args.RecipientProofTrieDepth
	w.owner.args.RecipientProofTrieDepth = 0
	require.Error(t, c.verifyCurrentTerminal(x.before, x.bRaw, x.ref, x.actual))
	w.owner.args.RecipientProofTrieDepth = depth

	// The evidence bound is charged for every header and proof node.
	limit := w.owner.args.RecipientEvidenceBytes
	for _, bound := range []int{len(x.bRaw), len(x.bRaw) + 1, len(x.bRaw) + 300, len(x.bRaw) + 600, 1200} {
		w.owner.args.RecipientEvidenceBytes = bound
		refused("evidence bound", x.before, x.bRaw, x.ref, x.actual)
	}
	w.owner.args.RecipientEvidenceBytes = limit
	empty := x.actual
	empty.dataProof = append([][]byte{nil}, x.actual.dataProof...)
	refused("empty proof node", x.before, x.bRaw, x.ref, empty)

	// A missing metachain proof.
	proof := w.source.proofs[string(x.hashes[2])]
	delete(w.source.proofs, string(x.hashes[2]))
	refused("missing proof", x.before, x.bRaw, x.ref, x.actual)
	w.source.proofs[string(x.hashes[2])] = proof

	// No metachain header carries the executed result at this root.
	rootless := x.actual
	rootless.root = bytes.Repeat([]byte{3}, 32)
	refused("no matching result", x.before, x.bRaw, x.ref, rootless)

	// The authenticated read disagrees with the claimed value or proof.
	value := x.actual
	value.value = append(bytes.Clone(x.actual.value), 0)
	refused("value", x.before, x.bRaw, x.ref, value)
	broken := x.actual
	broken.dataProof = [][]byte{[]byte("synthetic node")}
	refused("data proof", x.before, x.bRaw, x.ref, broken)

	// The history entry: another token, a LEG beyond the entry, a LEG to
	// another shard, another outcome and an empty slot.
	edit := func(f func(*RegistrationAckReferenceSnapshot)) RegistrationAckReferenceSnapshot {
		r := claudeRegackCloneRef(x.ref)
		f(&r)
		return r
	}
	refused("token", x.before, x.bRaw, edit(func(r *RegistrationAckReferenceSnapshot) { r.Token = []byte("OTHER-abcd12") }), x.actual)
	refused("leg range", x.before, x.bRaw, edit(func(r *RegistrationAckReferenceSnapshot) { r.Leg = 3 }), x.actual)
	refused("leg shard", x.before, x.bRaw, edit(func(r *RegistrationAckReferenceSnapshot) { r.Leg = 1 }), x.actual)
	refused("outcome", x.before, x.bRaw, edit(func(r *RegistrationAckReferenceSnapshot) { r.Outcome = bytes.Repeat([]byte{4}, 32) }), x.actual)
	refused("empty slot", x.before, x.bRaw, edit(func(r *RegistrationAckReferenceSnapshot) { r.Leg = 2; r.Outcome = make([]byte, 32) }), x.actual)

	require.NoError(t, c.verifyCurrentTerminal(x.before, x.bRaw, x.ref, x.actual))
}

func TestQualClaudeRegackSyntheticTerminalReferenceRefusals(t *testing.T) {
	w := newClaudeRegackWorld(t)
	c := w.app()
	ctx := context.Background()
	fault := errors.New("synthetic fault")
	unchanged := func(name string) {
		t.Helper()
		ref, records := w.observer.selected.Snapshot()
		require.Equal(t, w.ref, ref, name)
		require.Equal(t, w.records, records, name)
		require.Zero(t, w.observer.releaseCalls, name)
	}
	// Without the local source nothing is observed.
	require.ErrorIs(t, c.reconcileTerminalReference(ctx, w.ref), ErrRegistrationAckUnavailable)
	require.ErrorIs(t, c.reconcileTerminal(ctx), ErrRegistrationAckUnavailable)
	c.local = &registrationLocalSource{}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, c.reconcileTerminalReference(canceled, w.ref), ErrRegistrationAckUnavailable)
	authorize := c.authorize
	c.authorize = func() error { return fault }
	require.ErrorIs(t, c.reconcileTerminalReference(ctx, w.ref), ErrRegistrationAckUnavailable)
	c.authorize = authorize

	edit := func(f func(*RegistrationAckReferenceSnapshot)) RegistrationAckReferenceSnapshot {
		r := claudeRegackCloneRef(w.ref)
		f(&r)
		return r
	}
	for name, ref := range map[string]RegistrationAckReferenceSnapshot{
		"shard":    edit(func(r *RegistrationAckReferenceSnapshot) { r.Shard = 1 }),
		"leg":      edit(func(r *RegistrationAckReferenceSnapshot) { r.Leg = 1 }),
		"consumer": edit(func(r *RegistrationAckReferenceSnapshot) { r.Consumer = r.Consumer[:5] }),
		"effect":   edit(func(r *RegistrationAckReferenceSnapshot) { r.Effect = r.Effect[:5] }),
		"outcome":  edit(func(r *RegistrationAckReferenceSnapshot) { r.Outcome = nil }),
		"other consumer": edit(func(r *RegistrationAckReferenceSnapshot) {
			r.Consumer = bytes.Repeat([]byte{6}, len(r.Consumer))
		}),
	} {
		require.ErrorIs(t, c.reconcileTerminalReference(ctx, ref), ErrRegistrationAckUnavailable, name)
	}
	// The admin domain is unavailable.
	domain := w.destination.args.Domain
	w.destination.args.Domain = func() []byte { return nil }
	require.Error(t, c.reconcileTerminalReference(ctx, w.ref))
	w.destination.args.Domain = domain
	// The held application is not settled.
	w.retained(w.ref, w.pending())
	require.ErrorIs(t, c.reconcileTerminalReference(ctx, w.ref), ErrRegistrationAckUnavailable)
	w.retained(w.ref, w.records)
	// The current final tuple's records are unavailable.
	w.source.failure = fault
	require.Error(t, c.reconcileTerminalReference(ctx, w.ref))
	w.source.failure = nil
	// The sealed original release is absent on this host, so the current
	// metachain read refuses (registrationAckLocalSource_linux.go authorizeRegistrationRole).
	require.ErrorIs(t, c.reconcileTerminalReference(ctx, w.ref), ErrRegistrationAckUnavailable)
	// The journal reference read fails for the whole terminal pass.
	w.observer.refsErr = fault
	require.ErrorIs(t, c.reconcileTerminal(ctx), fault)
	w.observer.refsErr = nil
	require.ErrorIs(t, c.reconcileTerminal(canceled), ErrRegistrationAckUnavailable)
	unchanged("terminal refusals")
}

func TestQualClaudeRegackSyntheticReadSettledApplication(t *testing.T) {
	w := newClaudeRegackWorld(t)
	c := w.app()
	settled, err := c.readSettledApplication(w.ref)
	require.NoError(t, err)
	require.Equal(t, w.nextHash, settled.GetHeaderHash())
	exec := -1
	for i, r := range w.records {
		if r.Unit == dataRetriever.ExecutionResultsUnit {
			exec = i
		}
	}
	require.Positive(t, exec)
	for name, edit := range map[string]func([]RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot{
		"duplicate result": func(r []RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot { return append(r, r[exec]) },
		"other shard":      func(r []RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot { r[exec].Shard = 1; return r },
		"undecodable": func(r []RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot {
			r[exec].Record = []byte("synthetic")
			return r
		},
		"other hash": func(r []RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot {
			r[exec].Hash = bytes.Repeat([]byte{8}, 32)
			return r
		},
		"other epoch": func(r []RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot { r[exec].Epoch++; return r },
		"no result": func(r []RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot {
			return append(r[:exec:exec], r[exec+1:]...)
		},
	} {
		w.retained(w.ref, edit(claudeRegackCloneRecords(w.records)))
		got, e := c.readSettledApplication(w.ref)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable, name)
		require.Nil(t, got, name)
	}
	w.retained(w.ref, w.records)
	w.observer.recordsErr = errors.New("synthetic records unavailable")
	got, err := c.readSettledApplication(w.ref)
	require.Error(t, err)
	require.Nil(t, got)
}
