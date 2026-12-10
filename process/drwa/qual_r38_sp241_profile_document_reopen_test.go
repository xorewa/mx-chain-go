package drwa

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Only the retained structural profile vectors are stored as opaque ordinary
// documents, never under a native profile key. This checks persistence and
// decoding, not holder initialization, authority, currentness or admission.
func TestQualR38SP241OrdinaryProfileDocumentReopen(t *testing.T) {
	_, vectors := f2HolderVectors(t)
	valid := map[string]uint64{
		"profile-first-epoch-zero": 0,
		"profile-retained-nonzero": 3,
	}
	structural := map[string]bool{
		"profile-implicit-unmarked": true,
		"profile-invalid-boolean":   true,
		"profile-epoch-width":       true,
		"profile-omitted-field":     true,
		"profile-extra-field":       true,
		"profile-overlong-length":   true,
		"profile-unknown-tag":       true,
		"profile-truncated":         true,
		"profile-trailing":          true,
		"profile-length-truncated":  true,
		"profile-frame-too-large":   true,
		"profile-field-too-large":   true,
	}
	store := qualContainmentStore(t)
	account, err := store.GetExistingAccount(qualContainmentAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	selected := make([]f2HolderVector, 0, len(valid)+len(structural))
	key := func(name string) []byte {
		return []byte("fixture/ordinary/r38-profile-document/" + name)
	}
	for _, vector := range vectors {
		if vector.Kind != "profile" {
			continue
		}
		_, accepted := valid[vector.Name]
		if !accepted && !structural[vector.Name] {
			continue // Semantic profile predicates are not structural data.
		}
		raw, e := hex.DecodeString(vector.Hex)
		require.NoError(t, e)
		require.NotEmpty(t, raw)
		require.NoError(t, user.SaveKeyValue(key(vector.Name), raw))
		selected = append(selected, vector)
	}
	require.Len(t, selected, len(valid)+len(structural))
	require.NoError(t, store.SaveAccount(account))
	store = qualSP224Reopen(t, store)
	account, err = store.GetExistingAccount(qualContainmentAddress)
	require.NoError(t, err)
	user = account.(state.UserAccountHandler)
	codec, err := newHolderRecordCodec(sp238SCodec(t, store), holderSyntheticFieldBytes)
	require.NoError(t, err)
	root, journal := qualSP224State(t, store)
	root = bytes.Clone(root)
	require.Zero(t, journal)
	unchanged := func(t *testing.T) {
		t.Helper()
		gotRoot, gotJournal := qualSP224State(t, store)
		require.Equal(t, root, gotRoot)
		require.Equal(t, journal, gotJournal)
	}
	for _, vector := range selected {
		t.Run(vector.Name, func(t *testing.T) {
			expected, e := hex.DecodeString(vector.Hex)
			require.NoError(t, e)
			raw, _, e := user.RetrieveValue(key(vector.Name))
			require.NoError(t, e)
			require.Equal(t, expected, raw)
			unchanged(t)

			epoch, e := codec.readProfile(raw)
			if want, accepted := valid[vector.Name]; accepted {
				require.NoError(t, e)
				require.Equal(t, want, epoch)
				require.Equal(t, f2HolderVectorNumber(t, vector.Expected["control_epoch"]), epoch)
				encoded, encErr := codec.profileBody(epoch)
				require.NoError(t, encErr)
				require.Equal(t, expected, encoded)
			} else {
				require.ErrorIs(t, e, ErrHolderDecisionAdmission)
				require.Zero(t, epoch)
			}
			unchanged(t)
			again, _, e := user.RetrieveValue(key(vector.Name))
			require.NoError(t, e)
			require.Equal(t, expected, again)
			unchanged(t)
		})
	}
}
