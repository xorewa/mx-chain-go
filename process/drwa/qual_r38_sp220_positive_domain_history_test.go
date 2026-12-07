package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// The already-authorized membership storage component is exercised on its
// existing provisioned native fixture in both supported representations.
// No protocol registration, admission, or external message is constructed.
func TestQualR38SP220PositiveMembershipHistory(t *testing.T) {
	for _, auto := range []bool{false, true} {
		t.Run(fmt.Sprint(auto), func(t *testing.T) {
			f, s := qualProtectedFixture(t, auto)
			t.Cleanup(func() { require.NoError(t, f.adb.Close()) })
			tokens := [][]byte{[]byte("TOKEN-000001"), []byte("TOKEN-000002"), []byte("TOKEN-000003")}
			var roots [3][]byte
			check := func(g int) {
				t.Helper()
				account, err := f.adb.GetExistingAccount(core.SystemAccountAddress)
				require.NoError(t, err)
				system := account.(state.UserAccountHandler)
				count, err := readLocalMembershipCount(system)
				require.NoError(t, err)
				require.EqualValues(t, g+1, count)
				for i := 0; i <= g; i++ {
					present, err := s.membership(tokens[i])
					require.NoError(t, err)
					require.True(t, present)
					actual, _, err := system.RetrieveValue(qualIndexLiteralEntry(byte(i)))
					require.NoError(t, err)
					require.Equal(t, tokens[i], actual)
				}
				ordinary, _, err := system.RetrieveValue([]byte("ordinary-existing-leaf"))
				require.NoError(t, err)
				require.Equal(t, []byte("untouched"), ordinary)
				other, err := f.adb.GetExistingAccount(f.address)
				require.NoError(t, err)
				val, _, err := other.(state.UserAccountHandler).RetrieveValue(f.key)
				require.NoError(t, err)
				require.Equal(t, f.expected, val)
				actual, err := f.adb.RootHash()
				require.NoError(t, err)
				require.Equal(t, roots[g], actual)
				require.Zero(t, f.adb.JournalLen())
			}
			for g, token := range tokens {
				require.NoError(t, s.materializeMembership(token))
				root, err := f.adb.Commit()
				require.NoError(t, err)
				roots[g] = bytes.Clone(root)
				check(g)
			}
			require.NotEqual(t, roots[0], roots[1])
			require.NotEqual(t, roots[1], roots[2])
			for _, g := range []int{0, 2, 1, 2} {
				require.NoError(t, f.adb.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[g])))
				check(g)
			}
		})
	}
}
