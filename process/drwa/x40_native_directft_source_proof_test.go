package drwa

// SYNTHETIC in-process witness of the one committed source original. These
// nodes come from its actual native source state, never a recipient rewrite.

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

type x40FundedSourceProof struct {
	header                              *block.HeaderV3
	headerRaw, headerHash, root, txHash []byte
	keys, records                       map[string][]byte
	proofs                              map[string]AccountItemWitness
}

func x40CommitFundedSourceAndOpenReturn(t *testing.T, w *claudeDirectFTSourceWorld) *x40FundedSourceProof {
	t.Helper()
	_, raw, _, err := w.c.n.imp.executingBlock()
	require.NoError(t, err)
	header := &block.HeaderV3{}
	require.NoError(t, header.Unmarshal(raw))
	hash := w.codec.hasher.Compute(string(raw))
	w.c.clock.End(w.ctx)
	root := w.c.n.commit(header)
	db, ok := w.store.AccountsAdapter.(*state.AccountsDB)
	require.True(t, ok)
	main, err := db.GetTrie(root)
	require.NoError(t, err)
	accountProof, _, err := main.GetProof(core.SystemAccountAddress)
	require.NoError(t, err)
	account, err := db.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	data := user.DataTrie().(common.Trie)
	original, err := w.source.ProtoMarshalizer.Marshal(w.tx)
	require.NoError(t, err)
	txHash := w.codec.hasher.Compute(string(original))
	require.Equal(t, w.facts.OriginalHash, txHash)
	sourceKey, err := directFTSourceRecordKey(w.codec, txHash)
	require.NoError(t, err)
	recordRaw, _, err := user.RetrieveValue(sourceKey)
	require.NoError(t, err)
	record, err := decodeDirectFTSourceRecord(w.codec, w.c.domain, recordRaw, claudeDirectFTLimits)
	require.NoError(t, err)
	memberKey, _, err := w.effects.member(record.identity.token, record.identity.effect, record.identity.commitment)
	require.NoError(t, err)
	binding, err := w.funding.binding(record.identity.class, record.identity.effect)
	require.NoError(t, err)
	receiptKey, err := sourceReceiptKey(w.codec, txHash)
	require.NoError(t, err)
	keys := map[string][]byte{"source": sourceKey, "member": memberKey,
		"funding": append([]byte(carrierFundingPrefix), binding...), "receipt": receiptKey}
	proofs := make(map[string]AccountItemWitness, len(keys))
	records := make(map[string][]byte, len(keys))
	for name, key := range keys {
		value, _, e := user.RetrieveValue(key)
		require.NoError(t, e)
		require.NotEmpty(t, value, name)
		nodes, _, e := data.GetProof(key)
		require.NoError(t, e)
		proofs[name] = AccountItemWitness{AccountProof: accountProof, DataProof: nodes}
		records[name] = bytes.Clone(value)
	}
	w.ctx = w.c.open(w.c.n.next(false))
	return &x40FundedSourceProof{header: header, headerRaw: bytes.Clone(raw), headerHash: hash,
		root: bytes.Clone(root), txHash: bytes.Clone(txHash), keys: keys, records: records, proofs: proofs}
}
