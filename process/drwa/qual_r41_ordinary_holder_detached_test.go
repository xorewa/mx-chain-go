package drwa

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// The holder body codec returns detached document DATA, not current holder
// observations. Verify independent consumers can retain the decoded documents
// while the original buffers are reused and the native ordinary trie reopened.
func TestQualR41OrdinaryHolderDetachedReadback(t *testing.T) {
	_, vectors := f2HolderVectors(t)
	classes := map[string]HolderDecisionClass{
		"eligibility-valid-write":     HolderEligibilityDecision,
		"financial-crime-valid-write": HolderFinancialCrimeDecision,
	}
	store := qualContainmentStore(t)
	account, err := store.GetExistingAccount(qualContainmentAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	selected := make(map[string][]byte)
	for _, v := range vectors {
		if _, ok := classes[v.Name]; !ok {
			continue
		}
		require.NotContains(t, v.Expected, "refuse")
		raw, e := hex.DecodeString(v.Hex)
		require.NoError(t, e)
		require.NoError(t, user.SaveKeyValue([]byte("fixture/ordinary/r41/document/"+v.Name), raw))
		selected[v.Name] = raw
	}
	require.Len(t, selected, len(classes))
	require.NoError(t, store.SaveAccount(account))
	store = qualSP224Reopen(t, store)
	account, err = store.GetExistingAccount(qualContainmentAddress)
	require.NoError(t, err)
	user = account.(state.UserAccountHandler)
	codec, err := newHolderRecordCodec(sp238SCodec(t, store), holderSyntheticFieldBytes)
	require.NoError(t, err)
	before, journal := qualSP224State(t, store)

	for _, name := range []string{"eligibility-valid-write", "financial-crime-valid-write"} {
		t.Run(name, func(t *testing.T) {
			key := []byte("fixture/ordinary/r41/document/" + name)
			raw, _, e := user.RetrieveValue(key)
			require.NoError(t, e)
			require.Equal(t, selected[name], raw)
			buffer := bytes.Clone(raw)
			first, e := codec.decision(classes[name], buffer)
			require.NoError(t, e)
			second, e := codec.decision(classes[name], buffer)
			require.NoError(t, e)

			// Reusing the caller's scratch buffer cannot change either
			// independent decoded document.
			clear(buffer)
			require.Equal(t, first, second)
			want, e := codec.decision(classes[name], selected[name])
			require.NoError(t, e)
			require.Equal(t, want, first)

			// Releasing one consumer's returned data cannot change another
			// consumer's snapshot or a subsequent persisted read.
			clear(first.identity.token)
			clear(first.identity.holder)
			clear(first.commitment)
			require.Equal(t, want, second)
			again, _, e := user.RetrieveValue(key)
			require.NoError(t, e)
			require.Equal(t, selected[name], again)
			third, e := codec.decision(classes[name], again)
			require.NoError(t, e)
			require.Equal(t, want, third)
			require.False(t, third.eligibility.canonicalFinal)
			require.False(t, third.financialCrime.canonicalFinal)
			require.Empty(t, third.finalHeadDigest)
			require.Empty(t, third.finalCEBHash)
		})
	}
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}
