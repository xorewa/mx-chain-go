package processing

import (
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/vm"
)

// V1 (M6/M9) at block level. The issuer of an OPEN intent puts, in ONE
// metachain block and in nonce order, 50 ordinary ESDT issues with the
// ticker of his registration and then the registration itself. The native
// identifier search (esdt.createNewTokenIdentifier) derives its 50 suffixes
// from hash(caller || random seed): the ordinary issues take all of them, so
// the registration's native creation cannot form an identifier. Before the
// fix that refusal happened inside the registration's journal write and
// ProcessBlockProposal returned vm.ErrDRWAExecution ("DRWA execution context
// unavailable: token identifier could not be created"): the metachain block
// cannot be built while the sender keeps these transactions in the pool.
// Required: the block executes, the 50 issues create their tokens, the
// registration is an ordinary failed transaction, the intent stays OPEN.
func TestQualV1RegistrationIdentifierExhaustionInItsBlock(t *testing.T) {
	c := qualF6NewChain(t)
	c.sendIntent()
	r := c.r
	const occupied = 50
	header, headerHash := c.next()
	miniBlock := &block.MiniBlock{}
	for i := 0; i < occupied; i++ {
		call := "issue@" + hex.EncodeToString([]byte("Ordinary")) + "@" + hex.EncodeToString([]byte("TOKEN")) + "@" +
			hex.EncodeToString(big.NewInt(1000).Bytes()) + "@" + hex.EncodeToString([]byte{2})
		tx, hash, receipt := c.original(r.key, r.issuer, r.nonce, big.NewInt(1000), c.move+qualF6LiveESDTGas, call)
		r.nonce++
		pooled := c.pool(r.issuer, tx, hash, receipt)
		miniBlock.SenderShardID, miniBlock.ReceiverShardID, miniBlock.Type = pooled.SenderShardID, pooled.ReceiverShardID, pooled.Type
		miniBlock.TxHashes = append(miniBlock.TxHashes, pooled.TxHashes...)
	}
	tx, hash, receipt := c.original(r.key, r.issuer, r.nonce, big.NewInt(1000), c.move+2*qualF6LiveESDTGas+c.carriers, r.registrationCall())
	r.nonce++
	miniBlock.TxHashes = append(miniBlock.TxHashes, c.pool(r.issuer, tx, hash, receipt).TxHashes...)

	err := c.execute(header, headerHash, miniBlock)
	seen := c.w.outcome()
	issued := 0
	for _, line := range seen {
		if strings.HasPrefix(line, "issue|TOKEN-") {
			issued++
		}
	}
	t.Logf("V1_BLOCK identifier exhaustion block nonce %d: error %v (ErrDRWAExecution %v); retained %v; ordinary issues %d; outcome tail %q",
		header.Nonce, err, errors.Is(err, vm.ErrDRWAExecution), c.executionError(), issued, seen[max(0, len(seen)-3):])
	require.NoError(t, err, "the registration is a transaction of its block, never a processing error")
	require.NoError(t, c.executionError())
	require.Equal(t, occupied, issued, "the sender's ordinary issues took the 50 suffixes")
	const message = "invalid DRWA native creation: token identifier could not be created"
	signalled := 0
	for _, line := range seen {
		if strings.HasPrefix(line, "signalError|") {
			signalled++
			require.True(t, strings.HasSuffix(line, "|"+message), "%q", line)
		}
	}
	require.Equal(t, 1, signalled, "only the registration fails")
	require.Equal(t, "result|1000|"+message+"|@"+hex.EncodeToString([]byte("user error")), seen[len(seen)-1])
	require.Equal(t, drwaBuilders.Frame(r.body, []byte("OPEN"), nil), r.value("DRWA@registration@intent@"+string(r.intentID)))
	require.Equal(t, drwaBuilders.U64(0), r.value("DRWA@registry@count"))
	require.NoError(t, c.ordinaryIssue("ORDN"), "the next block executes")
}
