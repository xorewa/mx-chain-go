package processing

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// Ordinary-only native block context control. This does not establish a
// regulated transition identity, entitlement, or restart/recovery authority.
func TestQualBaseO3V3OrdinarySuccessiveContexts(t *testing.T) {
	c := qualF6NewChain(t)
	t.Cleanup(func() { require.NoError(t, c.blocks.Close()) })
	owner := c.w.owners.FinalityImport
	user, peer := c.w.node.user, c.w.node.peer
	var previous []byte
	for _, ticker := range []string{"OCTX", "OCNY"} {
		key, sender := qualSP238Key(t, c.w)
		call := "issue@" + hex.EncodeToString([]byte("Ordinary")) + "@" +
			hex.EncodeToString([]byte(ticker)) + "@03e8@02"
		tx, hash, receipt := c.original(key, sender, 0, big.NewInt(1000), c.move+qualF6LiveESDTGas, call)
		hdr, hdrHash := c.next()
		body := &block.Body{MiniBlocks: []*block.MiniBlock{c.pool(sender, tx, hash, receipt)}}
		encoded, err := c.w.source.ProtoMarshalizer.Marshal(hdr)
		require.NoError(t, err)
		require.NotEqual(t, previous, hdrHash)
		_, err = c.blocks.ProcessBlockProposal(hdr, hdrHash, body)
		require.NoError(t, err)
		executing, raw, epoch, err := owner.ExecutingBlock()
		require.NoError(t, err)
		require.Equal(t, hdrHash, executing)
		require.Equal(t, encoded, raw)
		require.Equal(t, hdr.Epoch, epoch)
		require.Same(t, owner, c.w.owners.FinalityImport)
		root, err := user.RootHash()
		require.NoError(t, err)
		require.NotEqual(t, c.root, root)
		require.Positive(t, user.JournalLen())
		require.NoError(t, c.blocks.CommitBlockProposalState(hdr, hdrHash))
		committed, err := user.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, committed)
		require.Zero(t, user.JournalLen())
		require.Zero(t, peer.JournalLen())
		require.Same(t, owner, c.w.owners.FinalityImport)
		_, _, _, err = owner.ExecutingBlock()
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.NoError(t, c.executionError())
		c.last, c.hash, c.nonce, c.root = hdr, hdrHash, hdr.Nonce, committed
		c.peerRoot, err = peer.RootHash()
		require.NoError(t, err)
		previous = hdrHash
	}
}
