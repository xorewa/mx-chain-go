package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// C17 (R58 coverage): the native recipient member reader names exactly one
// foreign producer shard, this node's own consumer shard and a hasher-size
// member hash. Any other shard relation is the same refusal on every node,
// before any block, pool or proof is read.
func TestC17R58RecipientNativeMemberRefusesAnotherShardRelation(t *testing.T) {
	c := newClaudeCovCanonicalRecipient(t)
	root, journal := qualSP224State(t, c.store)
	require.NotNil(t, c.original(t), "control: the genuine relation has a member")
	foreignSelf, err := sharding.NewMultiShardCoordinator(c.coord.NumberOfShards(), (c.f.consumer+1)%c.coord.NumberOfShards())
	require.NoError(t, err)
	require.NotEqual(t, c.f.consumer, foreignSelf.SelfId())
	for _, tc := range []struct {
		name     string
		coord    sharding.Coordinator
		producer uint32
		hash     []byte
	}{
		{"producer is the consumer", c.coord, c.f.consumer, c.txHash},
		{"producer outside the shard set", c.coord, c.coord.NumberOfShards(), c.txHash},
		{"producer is the metachain", c.coord, core.MetachainShardId, c.txHash},
		{"coordinator of another shard", foreignSelf, c.f.producer, c.txHash},
		{"short member hash", c.coord, c.f.producer, c.txHash[:len(c.txHash)-1]},
		{"long member hash", c.coord, c.f.producer, append(bytes.Clone(c.txHash), 0)},
	} {
		got, e := c.owner.readRecipientNativeOriginal(tc.coord, tc.producer, tc.hash)
		require.ErrorIs(t, e, ErrFinalityImport, tc.name)
		require.Same(t, ErrFinalityImport, e, tc.name)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e), tc.name)
		require.Nil(t, got, tc.name)
	}
	after, afterJournal := qualSP224State(t, c.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// C17 (R58 coverage): the same-S item verifier accepts a membership only for
// the block it was read in and its own foreign producer, and only under the
// membership's authenticated source execution. A membership whose source
// execution is not carried by its H is refused after the proof was charged.
func TestC17R58RecipientSourceItemRefusesAnotherMembershipBinding(t *testing.T) {
	c := newClaudeCovCanonicalRecipient(t)
	root, journal := qualSP224State(t, c.store)
	receipt := c.proofs["receipt"]
	item, err := c.owner.readRecipientSourceItem(c.original(t), core.SystemAccountAddress, c.keys["receipt"], receipt)
	require.NoError(t, err, "control: the genuine membership proves its item")
	require.Equal(t, c.records["receipt"], item.record)

	for _, tc := range []struct {
		name   string
		mutate func(*recipientNativeOriginal)
	}{
		{"another consumer block", func(m *recipientNativeOriginal) { m.consumerHash = c.f.hash([]byte("c17/another B")) }},
		{"another consumer shard", func(m *recipientNativeOriginal) { m.consumer = c.f.producer }},
		{"producer is the consumer", func(m *recipientNativeOriginal) { m.producer = m.consumer }},
	} {
		m := c.original(t)
		tc.mutate(m)
		before := m.effectProofBytes
		got, e := c.owner.readRecipientSourceItem(m, core.SystemAccountAddress, c.keys["receipt"], receipt)
		require.Same(t, ErrFinalityImport, e, tc.name)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e), tc.name)
		require.Nil(t, got, tc.name)
		require.Equal(t, before, m.effectProofBytes, "%s: refused before any proof is charged", tc.name)
	}

	// The native item reader needs its proof rules and trie depth.
	for _, tc := range []struct {
		name   string
		mutate func(*ArgsFinalityImport)
	}{
		{"no proof flags", func(a *ArgsFinalityImport) { a.RecipientProofFlags = nil }},
		{"no proof trie depth", func(a *ArgsFinalityImport) { a.RecipientProofTrieDepth = 0 }},
	} {
		args := c.args
		tc.mutate(&args)
		owner, e := NewFinalityImport(args)
		require.NoError(t, e, tc.name)
		require.NoError(t, owner.BeginBlock(c.b, c.bHash), tc.name)
		m, e := owner.readRecipientNativeOriginal(c.coord, c.f.producer, c.txHash)
		require.NoError(t, e, "%s: membership itself needs no item proof rules", tc.name)
		got, e := owner.readRecipientSourceItem(m, core.SystemAccountAddress, c.keys["receipt"], receipt)
		require.Same(t, ErrFinalityImport, e, tc.name)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e), tc.name)
		require.Nil(t, got, tc.name)
		owner.EndBlock(false)
	}

	// A source execution that H does not carry has no authenticated root.
	m := c.original(t)
	m.origin = c.f.hash([]byte("c17/another source execution"))
	before := m.effectProofBytes
	got, err := c.owner.readRecipientSourceItem(m, core.SystemAccountAddress, c.keys["receipt"], receipt)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.ErrorIs(t, err, ErrInvalidAccountWitness)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Nil(t, got)
	require.Less(t, m.effectProofBytes, before, "the refused proof consumed its charged allowance")

	after, afterJournal := qualSP224State(t, c.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
