package drwa

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// Lane T measurement (DEFECTS 25, receipt route ii), side by side. Two
// metachain validators hold the same signed originals; validator A pooled the
// accepted registration WITH its native validation receipt (it validated that
// response itself), validator B pooled it WITHOUT (its response was answered
// from its verifier cache or its verified-transactions whitelist). Both process
// the same miniblock bytes from the same accounts state. The world is built
// once; B is A's pool with that one receipt removed, and the accounts are
// reverted to the snapshot before each run, so the pre-state, the miniblock and
// every transaction are identical and only the pooled receipt differs.
func TestQualLanetReceiptRouteSideBySide(t *testing.T) {
	b := lanetBlockBuild(t, func(b *lanetBlock) {
		w := b.bw.w
		b.entries = append(b.entries, lanetBlockEntry{"1 accepted registration", w.tx, w.receipt, w.hash})
	})
	hash := string(b.bw.w.hash)
	receipt := b.pool.receipts[hash]
	require.NotNil(t, receipt, "validator A holds the receipt")

	rawMiniBlock, err := integrationtests.TestMarshalizer.Marshal(b.mb)
	require.NoError(t, err)
	miniBlockHash := hex.EncodeToString(integrationtests.TestHasher.Compute(string(rawMiniBlock)))

	snapshot := b.bw.w.store.JournalLen()
	before, err := b.bw.w.store.RootHash()
	require.NoError(t, err)

	type side struct {
		Validator     string            `json:"validator"`
		MiniBlockHash string            `json:"miniblock_hash"`
		RootBefore    string            `json:"accounts_root_before"`
		RootAfter     string            `json:"accounts_root_after"`
		Result        *lanetBlockResult `json:"process_miniblock"`
	}
	run := func(name string, withReceipt bool) side {
		require.NoError(t, b.bw.w.store.RevertToSnapshot(snapshot))
		root, rootErr := b.bw.w.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, before, root, "%s starts from the same accounts state", name)
		if withReceipt {
			b.pool.receipts[hash] = receipt
		} else {
			delete(b.pool.receipts, hash)
		}
		res := b.run(t, 1)
		after, afterErr := b.bw.w.store.RootHash()
		require.NoError(t, afterErr)
		s := side{Validator: name, MiniBlockHash: miniBlockHash, RootBefore: hex.EncodeToString(root), RootAfter: hex.EncodeToString(after), Result: res}
		raw, jsonErr := json.Marshal(s)
		require.NoError(t, jsonErr)
		t.Logf("LANETSIDE %s", raw)
		return s
	}

	a := run("A pooled with receipt", true)
	v := run("B pooled without receipt", false)
	again := run("A again (determinism)", true)

	// Validator A, with the receipt.
	require.Empty(t, a.Result.Err)
	require.Equal(t, 1, a.Result.Index)
	require.Equal(t, "CONSUMED", a.Result.IntentStatus)
	require.Equal(t, uint64(1), a.Result.RegistryCount)
	require.Equal(t, "successor (transferOwnership executed)", a.Result.AAAOwner)

	// Lane T pinned here, as a MEASUREMENT of DEFECTS item 25, that validator
	// B (no receipt) ended in the fatal class and in ANOTHER accounts state
	// than validator A. With construction C (owner decision 80, conditional)
	// the lease authenticates the original itself at execution and the
	// receipt is not consulted: the two validators decide alike. Moved by
	// Lane E in the commit of the lease's consumer.
	require.Empty(t, v.Result.Err)
	require.False(t, v.Result.IsDRWA)
	require.Equal(t, a.Result.Index, v.Result.Index)
	require.Equal(t, a.Result.IntentStatus, v.Result.IntentStatus)
	require.Equal(t, a.Result.RegistryCount, v.Result.RegistryCount)
	require.Equal(t, a.Result.AAAOwner, v.Result.AAAOwner)

	require.Equal(t, a.MiniBlockHash, v.MiniBlockHash)
	require.Equal(t, a.RootBefore, v.RootBefore)
	require.Equal(t, a.RootAfter, v.RootAfter, "the two validators end in the SAME accounts state")
	require.Equal(t, a.RootAfter, again.RootAfter, "validator A's outcome is reproducible")
	require.Equal(t, a.Result.Index, again.Result.Index)
}
