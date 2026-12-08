package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// TEST ONLY ordinary native committed trie data. A retained native root or
// independently content-addressed node is not itself a registration LEG.
// Verify that incomplete or unrelated history never changes retention or
// the current account state, even after an actual ordinary account commit.
func TestDep2Round29RegistrationRootRejectsUnrelatedNativeTrie(t *testing.T) {
	n := newSP222Node(t, 0, true)
	args := n.imp.args
	args.RecipientEvidenceBytes = 65536
	args.RecipientProofFlags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	args.RecipientProofTrieDepth = 5
	owner, err := NewFinalityImport(args)
	require.NoError(t, err)
	retention := &registrationAckSourceObserver{}
	// The codec belongs to this same native store. No bound authority,
	// protected writer, or active original is supplied to the read.
	destination := &AdminEffectFunction{codec: sp238SCodec(t, n.store),
		args: ArgsAdminEffectFunction{Shard: 0, Domain: func() []byte { return bytes.Clone(sp232Domain) }}}
	reader := &registrationAckShardApplication{owner: owner, retention: retention, destination: destination}
	ref := RegistrationAckReferenceSnapshot{Shard: 0, Effect: args.Hasher.Compute("ordinary absent registration")}
	recordsOf := func(path ...[][]byte) []RegistrationAckRecordSnapshot {
		t.Helper()
		records := []RegistrationAckRecordSnapshot{}
		for _, proof := range path {
			for _, raw := range proof {
				records = append(records, RegistrationAckRecordSnapshot{Unit: dataRetriever.UserAccountsUnit,
					Shard: 0, Hash: args.Hasher.Compute(string(raw)), Record: bytes.Clone(raw)})
			}
		}
		return records
	}
	read := func(root []byte, ref RegistrationAckReferenceSnapshot, records []RegistrationAckRecordSnapshot) {
		t.Helper()
		before, journal := qualSP224State(t, n.store)
		result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{RootHash: root, HeaderEpoch: n.tip.GetEpoch()}}
		require.ErrorIs(t, reader.verifyApplicationRoot(ref, result, records), ErrRegistrationAckUnavailable)
		require.Zero(t, retention.releaseCalls)
		require.Nil(t, retention.selected)
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
	}
	mainProof := func(root []byte) [][]byte {
		t.Helper()
		dbArgs, _ := qualContainmentArgs(t, n.store.backing)
		reopened, err := dbArgs.Trie.Recreate(holders.NewDefaultRootHashesHolder(root))
		require.NoError(t, err)
		proof, raw, err := reopened.GetProof(core.SystemAccountAddress)
		require.NoError(t, err)
		require.NotEmpty(t, raw)
		require.NotEmpty(t, proof)
		return proof
	}
	t.Run("account committed with no registration data", func(t *testing.T) {
		root, _ := qualSP224State(t, n.store)
		records := recordsOf(mainProof(root))
		require.NotEmpty(t, records)
		read(root, ref, nil)     // root not retained
		read(root, ref, records) // account-only path cannot supply a protected LEG
		bad := append([]RegistrationAckRecordSnapshot(nil), records...)
		bad[0].Shard = 1
		read(root, ref, bad)
		bad[0] = records[0]
		bad[0].Record = []byte("unrelated bytes")
		read(root, ref, bad)
		bad[0] = records[0]
		tooSmall := args
		tooSmall.RecipientEvidenceBytes = len(records[0].Record) - 1
		limited, err := NewFinalityImport(tooSmall)
		require.NoError(t, err)
		old := reader.owner
		reader.owner = limited
		read(root, ref, records)
		reader.owner = old
	})
	t.Run("native data belongs only to an ordinary key", func(t *testing.T) {
		key := []byte("ordinary native key")
		account, err := n.store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		require.NoError(t, user.SaveKeyValue(key, []byte("ordinary native value")))
		require.NoError(t, n.store.SaveAccount(account))
		root, err := n.store.Commit()
		require.NoError(t, err)
		userAccount, err := n.store.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		user = userAccount.(state.UserAccountHandler)
		proof, _, err := user.DataTrie().(common.Trie).GetProof(key)
		require.NoError(t, err)
		require.NotEmpty(t, proof)
		main := mainProof(root)
		read(root, ref, recordsOf(main))        // child unavailable
		read(root, ref, recordsOf(main, proof)) // retained ordinary data is not the LEG
		ordinary, _, err := user.RetrieveValue(key)
		require.NoError(t, err)
		require.Equal(t, []byte("ordinary native value"), ordinary)
	})
}
