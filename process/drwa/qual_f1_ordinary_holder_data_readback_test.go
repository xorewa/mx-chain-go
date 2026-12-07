package drwa

import (
	"encoding/hex"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Retain only the exact two existing positive structural body specimens as
// ordinary document values in the native fixture account's data trie. The
// record decoder must reconstruct the disclosed fields after restart but must
// not confer any currentness, holder authority, or canonical-final status.
// No holder record key, certificate, native decision writer, or state
// promotion participates in this test.
func TestQualF1OrdinaryHolderBodyDataReadback(t *testing.T) {
	_, vectors := f2HolderVectors(t)
	wanted := map[string]HolderDecisionClass{
		"eligibility-valid-write":     HolderEligibilityDecision,
		"financial-crime-valid-write": HolderFinancialCrimeDecision,
	}
	selected := make([]f2HolderVector, 0, len(wanted))
	store := qualContainmentStore(t)
	account, err := store.GetExistingAccount(qualContainmentAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	for _, v := range vectors {
		if _, ok := wanted[v.Name]; !ok {
			continue
		}
		require.NotContains(t, v.Expected, "refuse")
		raw, e := hex.DecodeString(v.Hex)
		require.NoError(t, e)
		key := []byte("fixture/ordinary/body-data/" + v.Name)
		require.NoError(t, user.SaveKeyValue(key, raw))
		selected = append(selected, v)
	}
	require.Len(t, selected, len(wanted))
	require.NoError(t, store.SaveAccount(account))
	store = qualSP224Reopen(t, store)

	account, err = store.GetExistingAccount(qualContainmentAddress)
	require.NoError(t, err)
	user = account.(state.UserAccountHandler)
	codec, err := newHolderRecordCodec(sp238SCodec(t, store), holderSyntheticFieldBytes)
	require.NoError(t, err)
	before, journal := qualSP224State(t, store)
	for _, v := range selected {
		t.Run(v.Name, func(t *testing.T) {
			raw, e := hex.DecodeString(v.Hex)
			require.NoError(t, e)
			stored, _, e := user.RetrieveValue([]byte("fixture/ordinary/body-data/" + v.Name))
			require.NoError(t, e)
			require.Equal(t, raw, stored)
			d, e := codec.decision(wanted[v.Name], stored)
			require.NoError(t, e)
			require.Equal(t, wanted[v.Name], d.class)
			require.Equal(t, f2HolderVectorHex(t, v.Expected["token"]), d.identity.token)
			require.Equal(t, f2HolderVectorHex(t, v.Expected["wallet"]), d.identity.holder)
			require.Equal(t, f2HolderVectorNumber(t, v.Expected["ceb_epoch"]), d.identity.cebEpoch)
			require.Equal(t, f2HolderVectorNumber(t, v.Expected["control_epoch"]), d.identity.holderControlEpoch)
			require.Equal(t, f2HolderVectorNumber(t, v.Expected["version"]), d.version)
			require.Equal(t, f2HolderVectorNumber(t, v.Expected["authority_version"]), d.authority)
			require.Equal(t, f2HolderVectorHex(t, v.Expected["commitment"]), d.commitment)
			if d.class == HolderEligibilityDecision {
				f := d.eligibility
				require.Equal(t, f2HolderVectorBool(t, v.Expected["may_hold"]), f.mayHold)
				require.Equal(t, f2HolderVectorBool(t, v.Expected["may_send"]), f.maySend)
				require.Equal(t, f2HolderVectorBool(t, v.Expected["may_receive"]), f.mayReceive)
				require.Equal(t, f2HolderVectorBool(t, v.Expected["transfer_locked"]), f.transferLocked)
				require.Equal(t, f2HolderVectorBool(t, v.Expected["receive_locked"]), f.receiveLocked)
				require.Equal(t, f2HolderVectorNumber(t, v.Expected["valid_from"]), f.validFrom)
				require.Equal(t, f2HolderVectorNumber(t, v.Expected["valid_until"]), f.validUntil)
			} else {
				f := d.financialCrime
				require.Equal(t, f2HolderVectorBool(t, v.Expected["cleared"]), f.cleared)
				require.Equal(t, f2HolderVectorNumber(t, v.Expected["clearance_valid_until"]), f.clearanceValidUntil)
			}
			require.False(t, d.eligibility.canonicalFinal)
			require.False(t, d.financialCrime.canonicalFinal)
			require.Empty(t, d.finalHeadDigest)
			require.Empty(t, d.finalCEBHash)
			require.Nil(t, d.sourceMustRemainEligible)
		})
	}
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}
