package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// The approved envelope specimens are opaque ordinary documents in the
// fixture account, never a physical holder head or a pending/canonical
// observation. Reading their bytes after native trie recreation must retain
// the structural key, outer fields and decoded body without inferring
// authority, currentness, finality, or a successful operation.
func TestQualF1OrdinaryHolderEnvelopeDataReadback(t *testing.T) {
	base, vectors := f2HolderVectors(t)
	wanted := map[string]HolderDecisionClass{
		"outer-first-eligibility":     HolderEligibilityDecision,
		"outer-successor-eligibility": HolderEligibilityDecision,
		"outer-first-crime":           HolderFinancialCrimeDecision,
	}
	selected := make([]f2HolderVector, 0, len(wanted))
	store := qualContainmentStore(t)
	account, err := store.GetExistingAccount(qualContainmentAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	var profileKeySpec *f2HolderVector
	for _, v := range vectors {
		if v.Name == "profile-logical-key" {
			spec := v
			profileKeySpec = &spec
		}
		if _, ok := wanted[v.Name]; !ok {
			continue
		}
		require.NotContains(t, v.Expected, "refuse")
		raw, e := hex.DecodeString(v.Hex)
		require.NoError(t, e)
		require.NoError(t, user.SaveKeyValue([]byte("fixture/ordinary/envelope-doc/"+v.Name), raw))
		selected = append(selected, v)
	}
	require.Len(t, selected, len(wanted))
	require.NotNil(t, profileKeySpec)
	require.NoError(t, store.SaveAccount(account))
	store = qualSP224Reopen(t, store)

	account, err = store.GetExistingAccount(qualContainmentAddress)
	require.NoError(t, err)
	user = account.(state.UserAccountHandler)
	codec, err := newHolderRecordCodec(sp238SCodec(t, store), holderSyntheticFieldBytes)
	require.NoError(t, err)
	before, journal := qualSP224State(t, store)
	before = bytes.Clone(before)
	require.Zero(t, journal)
	unchanged := func(t *testing.T) {
		t.Helper()
		after, afterJournal := qualSP224State(t, store)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
	}
	profileKey, err := codec.profileKey(f2HolderVectorHex(t, base["wallet"]))
	require.NoError(t, err)
	require.Equal(t, f2HolderVectorHex(t, profileKeySpec.Expected["key_hex"]), profileKey)

	for _, v := range selected {
		t.Run(v.Name, func(t *testing.T) {
			var body map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(v.Expected["body"], &body))
			token := f2HolderVectorHex(t, body["token"])
			wallet := f2HolderVectorHex(t, body["wallet"])
			raw, e := hex.DecodeString(v.Hex)
			require.NoError(t, e)
			stored, _, e := user.RetrieveValue([]byte("fixture/ordinary/envelope-doc/" + v.Name))
			require.NoError(t, e)
			require.Equal(t, raw, stored)
			unchanged(t)
			key, e := HolderDecisionKey(wanted[v.Name], token, wallet)
			require.NoError(t, e)
			require.Equal(t, f2HolderVectorHex(t, v.Expected["key"]), key)
			outer, e := codec.fields(stored, 5)
			require.NoError(t, e)
			require.Equal(t, key, outer[0])
			require.Equal(t, f2HolderVectorNumber(t, v.Expected["version"]), binary.BigEndian.Uint64(outer[1]))
			require.Equal(t, f2HolderVectorHex(t, v.Expected["predecessor"]), outer[2])
			require.Equal(t, f2HolderVectorHex(t, v.Expected["origin"]), outer[4])

			record, e := codec.decisionEnvelope(wanted[v.Name], token, wallet, stored)
			require.NoError(t, e)
			require.Equal(t, wanted[v.Name], record.class)
			require.Equal(t, token, record.identity.token)
			require.Equal(t, wallet, record.identity.holder)
			require.Equal(t, f2HolderVectorNumber(t, body["ceb_epoch"]), record.identity.cebEpoch)
			require.Equal(t, f2HolderVectorNumber(t, body["control_epoch"]), record.identity.holderControlEpoch)
			require.Equal(t, f2HolderVectorNumber(t, body["version"]), record.version)
			require.Equal(t, f2HolderVectorNumber(t, body["authority_version"]), record.authority)
			require.Equal(t, f2HolderVectorHex(t, body["commitment"]), record.commitment)
			require.False(t, record.eligibility.canonicalFinal)
			require.False(t, record.financialCrime.canonicalFinal)
			require.Empty(t, record.finalHeadDigest)
			require.Empty(t, record.finalCEBHash)
			require.Nil(t, record.sourceMustRemainEligible)
			if wanted[v.Name] == HolderEligibilityDecision {
				require.Equal(t, f2HolderVectorBool(t, body["may_hold"]), record.eligibility.mayHold)
				require.Equal(t, f2HolderVectorBool(t, body["may_send"]), record.eligibility.maySend)
				require.Equal(t, f2HolderVectorBool(t, body["may_receive"]), record.eligibility.mayReceive)
				require.Equal(t, f2HolderVectorBool(t, body["transfer_locked"]), record.eligibility.transferLocked)
				require.Equal(t, f2HolderVectorBool(t, body["receive_locked"]), record.eligibility.receiveLocked)
				require.Equal(t, f2HolderVectorNumber(t, body["valid_from"]), record.eligibility.validFrom)
				require.Equal(t, f2HolderVectorNumber(t, body["valid_until"]), record.eligibility.validUntil)
			} else {
				require.Equal(t, f2HolderVectorBool(t, body["cleared"]), record.financialCrime.cleared)
				require.Equal(t, f2HolderVectorNumber(t, body["clearance_valid_until"]), record.financialCrime.clearanceValidUntil)
			}
			unchanged(t)
			// A separate ordinary read observes exactly the same bytes after
			// decoder use; no native pending or final head was established.
			again, _, e := user.RetrieveValue([]byte("fixture/ordinary/envelope-doc/" + v.Name))
			require.NoError(t, e)
			require.Equal(t, raw, again)
			unchanged(t)
		})
	}
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}
