package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// E.13.3 and E.14: a formerly admitted successor must still satisfy the local
// native code-free requirement when a governed replacement actually applies.
// This is only the local suitability factor, not an authority or custody proof.
func TestQualF4SP236CurrentSuccessorSuitability(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w, old := sp236Ready(t, family)
			_, legs := w.meta.open(w.handover(old, w.successor, "replacement"))
			account, err := w.db.LoadAccount(w.successor)
			require.NoError(t, err)
			user := account.(state.UserAccountHandler)
			user.SetCode([]byte("fixture account code"))
			require.NoError(t, w.db.SaveAccount(user))
			_, err = w.db.Commit()
			require.NoError(t, err)
			loaded, err := w.db.GetExistingAccount(w.successor)
			require.NoError(t, err)
			require.NotEmpty(t, loaded.(state.UserAccountHandler).GetCodeHash())
			_ = w.refusedLeg("successor no longer code-free", legs[0])
			require.Contains(t, w.rolesOf(old), core.ESDTRoleNFTCreate)
			require.Empty(t, w.rolesOf(w.successor))
			require.Equal(t, []byte{3}, w.item(old, w.nonceKey()))
		})
	}
}
