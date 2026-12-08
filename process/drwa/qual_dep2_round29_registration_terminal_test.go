package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// TEST ONLY native header store fixture: the local observer has no remote
// terminal account observation. A real header lookup does not authorize
// release of an item when the account proof or historical result is missing.
func TestDep2Round29RegistrationTerminalUnavailableHistory(t *testing.T) {
	n := newSP222Node(t, 0, true)
	args := n.imp.args
	args.RecipientEvidenceBytes = 65536
	args.RecipientProofTrieDepth = 5
	args.RecipientProofFlags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	owner, err := NewFinalityImport(args)
	require.NoError(t, err)
	journal := &registrationAckSourceObserver{}
	c := &registrationAckShardApplication{owner: owner, retention: journal}
	root, beforeJournal := qualSP224State(t, n.store)

	makeHeader := func(shard uint32, refs [][]byte) (*block.HeaderV3, []byte) {
		t.Helper()
		h := &block.HeaderV3{Nonce: 11, Round: 21, Epoch: 3, ShardID: shard,
			ChainID: []byte("unit-chain"), MetaBlockHashes: refs, LastExecutionResult: &block.ExecutionResultInfo{}}
		raw, e := n.mar.Marshal(h)
		require.NoError(t, e)
		return h, raw
	}
	// A detached observation, not proof: the meta header exists in the
	// retained unit fixture, but no terminal account observation is held.
	remote := nativeRegistrationAppliedSource{hash: bytes.Clone(n.metaHsh),
		root: bytes.Clone(root), nonce: n.metaTip.Nonce, value: []byte("test-only detached report")}
	if len(remote.root) != args.Hasher.Size() {
		// The empty system account has a native empty root representation.
		// Use a header digest as a detached, unverified root descriptor.
		remote.root = bytes.Clone(n.metaHsh)
	}
	ref := RegistrationAckReferenceSnapshot{}
	h, raw := makeHeader(0, [][]byte{n.metaHsh})
	info := holders.NewBlockInfo(args.Hasher.Compute(string(raw)), h.Nonce, root)
	assertRefused := func() {
		t.Helper()
		after, j := qualSP224State(t, n.store)
		require.Equal(t, root, after)
		require.Equal(t, beforeJournal, j)
		require.Zero(t, journal.releaseCalls)
		require.Nil(t, journal.selected)
	}
	t.Run("wrong current header", func(t *testing.T) {
		wrong, wrongRaw := makeHeader(1, [][]byte{n.metaHsh})
		before := holders.NewBlockInfo(args.Hasher.Compute(string(wrongRaw)), wrong.Nonce, root)
		n.src.asked = nil
		require.ErrorIs(t, c.verifyCurrentTerminal(before, wrongRaw, ref, remote), ErrRegistrationAckUnavailable)
		require.Empty(t, n.src.asked)
		require.ErrorIs(t, c.verifyCurrentTerminal(info, nil, ref, remote), ErrRegistrationAckUnavailable)
		require.Empty(t, n.src.asked)
		assertRefused()
	})
	t.Run("missing committed metachain reference", func(t *testing.T) {
		empty, emptyRaw := makeHeader(0, nil)
		before := holders.NewBlockInfo(args.Hasher.Compute(string(emptyRaw)), empty.Nonce, root)
		n.src.asked = nil
		require.ErrorIs(t, c.verifyCurrentTerminal(before, emptyRaw, ref, remote), ErrRegistrationAckUnavailable)
		require.Empty(t, n.src.asked)
		assertRefused()
	})
	t.Run("missing executed header", func(t *testing.T) {
		unavailable := remote
		unavailable.hash = args.Hasher.Compute("test-only absent header")
		n.src.asked = nil
		require.ErrorIs(t, c.verifyCurrentTerminal(info, raw, ref, unavailable), ErrRegistrationAckUnavailable)
		require.Equal(t, []string{"h:" + string(unavailable.hash)}, n.src.asked)
		assertRefused()
	})
	t.Run("legacy executed header", func(t *testing.T) {
		legacy := remote
		legacy.hash, legacy.nonce = bytes.Clone(n.legacy), 29
		n.src.asked = nil
		require.ErrorIs(t, c.verifyCurrentTerminal(info, raw, ref, legacy), ErrRegistrationAckUnavailable)
		require.Equal(t, []string{"h:" + string(legacy.hash)}, n.src.asked)
		assertRefused()
	})
	t.Run("wrong executed nonce", func(t *testing.T) {
		wrong := remote
		wrong.nonce++
		n.src.asked = nil
		require.ErrorIs(t, c.verifyCurrentTerminal(info, raw, ref, wrong), ErrRegistrationAckUnavailable)
		require.Equal(t, []string{"h:" + string(remote.hash)}, n.src.asked)
		assertRefused()
	})
	t.Run("complete header walk without account result", func(t *testing.T) {
		// The retained header chain alone is not an account result. The
		// existing test source has these header/proof items, but none of
		// the headers carries a result covering the selected observation.
		earlier := remote
		earlier.hash, earlier.nonce = bytes.Clone(n.bases[0]), 30
		n.src.asked = nil
		require.ErrorIs(t, c.verifyCurrentTerminal(info, raw, ref, earlier), ErrRegistrationAckUnavailable)
		want := []string{"h:" + string(earlier.hash)}
		for i := len(n.bases) - 1; i >= 0; i-- {
			want = append(want, "h:"+string(n.bases[i]), "p:"+string(n.bases[i]))
		}
		require.Equal(t, want, n.src.asked)
		assertRefused()
	})
	t.Run("missing anchor proof", func(t *testing.T) {
		// The native header lookup is available, but its proof was pruned.
		// No replacement is generated by this test.
		delete(n.src.proofs, string(n.metaHsh))
		n.src.asked = nil
		require.ErrorIs(t, c.verifyCurrentTerminal(info, raw, ref, remote), ErrRegistrationAckUnavailable)
		require.Equal(t, []string{"h:" + string(remote.hash), "h:" + string(n.metaHsh), "p:" + string(n.metaHsh)}, n.src.asked)
		assertRefused()
	})
}
