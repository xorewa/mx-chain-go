package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// TEST ONLY ordinary committed account state and header retrieval data.
// Matching native result metadata without the required account evidence
// must not become a terminal registration observation. Exercise both the
// exact byte boundary and the actual read's fail-closed behavior.
func TestDep2Round29RegistrationTerminalRequiresBoundedAccountEvidence(t *testing.T) {
	n := newSP222Node(t, 0, true)
	account, err := n.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary-local-readback"), []byte("unrelated value")))
	require.NoError(t, n.store.SaveAccount(account))
	root, err := n.store.Commit()
	require.NoError(t, err)
	require.Len(t, root, n.imp.args.Hasher.Size())
	_, journalBefore := qualSP224State(t, n.store)

	executed := &block.MetaBlockV3{Nonce: 40, Round: 50, Epoch: 4, ChainID: []byte("unit-chain")}
	sHash := n.hold(executed)
	sRaw, err := n.mar.Marshal(executed)
	require.NoError(t, err)
	carrying := &block.MetaBlockV3{Nonce: 41, Round: 51, Epoch: 4, ChainID: []byte("unit-chain"), PrevHash: bytes.Clone(sHash),
		ExecutionResults: []*block.MetaExecutionResult{
			{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
				HeaderHash: sHash, HeaderNonce: executed.Nonce, HeaderRound: executed.Round, HeaderEpoch: executed.Epoch, RootHash: root}}},
		}}
	hHash := n.hold(carrying)
	hRaw, err := n.mar.Marshal(carrying)
	require.NoError(t, err)
	hProof, err := n.mar.Marshal(n.src.proofs[string(hHash)])
	require.NoError(t, err)
	consumer := &block.HeaderV3{ShardID: 0, Epoch: 4, Nonce: 12, Round: 52, ChainID: []byte("unit-chain"),
		MetaBlockHashes: [][]byte{hHash}, LastExecutionResult: &block.ExecutionResultInfo{}}
	bRaw, err := n.mar.Marshal(consumer)
	require.NoError(t, err)
	before := holders.NewBlockInfo(n.hash(consumer), consumer.Nonce, root)
	actual := nativeRegistrationAppliedSource{hash: sHash, nonce: executed.Nonce, root: root, value: []byte("ordinary observation, no admin history")}

	// Byte accounting from the actual serialized headers, not from the
	// verifier. These spans have no authority or proof semantics.
	headers := len(bRaw) + len(sRaw)
	ordinarySpan := []byte("unavailable proof span")
	anchorCost := len(hRaw) + len(hProof)
	for _, tc := range []struct {
		name       string
		max        int
		proofs     [][]byte
		data       [][]byte
		wantAnchor bool
	}{
		{name: "executed header exceeds cap", max: headers - 1},
		{name: "account span exceeds cap", max: headers, proofs: [][]byte{ordinarySpan}},
		{name: "empty data span after account bytes", max: headers + len(ordinarySpan), proofs: [][]byte{ordinarySpan}, data: [][]byte{nil}},
		{name: "anchor proof exceeds cap", max: headers + anchorCost - 1, wantAnchor: true},
		{name: "matching result without an account proof", max: 65536, wantAnchor: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := n.imp.args
			args.RecipientEvidenceBytes = tc.max
			args.RecipientProofFlags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
			args.RecipientProofTrieDepth = 5
			owner, err := NewFinalityImport(args)
			require.NoError(t, err)
			retention := &registrationAckSourceObserver{}
			c := &registrationAckShardApplication{owner: owner, retention: retention}
			observed := actual
			observed.accountProof, observed.dataProof = tc.proofs, tc.data
			n.src.asked = nil
			require.ErrorIs(t, c.verifyCurrentTerminal(before, bRaw, RegistrationAckReferenceSnapshot{}, observed), ErrRegistrationAckUnavailable)
			want := []string{"h:" + string(sHash)}
			if tc.wantAnchor {
				want = append(want, "h:"+string(hHash), "p:"+string(hHash))
			}
			require.Equal(t, want, n.src.asked)
			require.Zero(t, retention.releaseCalls)
			require.Nil(t, retention.selected)
			after, j := qualSP224State(t, n.store)
			require.Equal(t, root, after)
			require.Equal(t, journalBefore, j)
		})
	}
}
