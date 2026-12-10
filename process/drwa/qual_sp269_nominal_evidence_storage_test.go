package drwa

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// S6 ordinary application-storage preservation only. Every operation is
// a lawful write to a normal application key. The independent expected map
// spans successive committed native account states; no protected namespace
// or classification claim is made.
func TestQualSP269NominalS6FullStorageObservations(t *testing.T) {
	for _, seed := range []int64{42} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			f := qualNativeReaderFixture(t, false, 0)
			t.Cleanup(func() { require.NoError(t, f.adb.Close()) })
			addresses := [][]byte{f.address, bytes.Repeat([]byte{2}, 32)}
			keys := [][]byte{[]byte("inventory/amount"), []byte("inventory/tag")}
			expected := [2][2][]byte{}
			for i, address := range addresses {
				account, err := f.adb.LoadAccount(address)
				require.NoError(t, err)
				for j, key := range keys {
					expected[i][j] = []byte(fmt.Sprintf("initial-%d-%d", i, j))
					require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, expected[i][j]))
				}
				require.NoError(t, f.adb.SaveAccount(account))
			}
			_, err := f.adb.Commit()
			require.NoError(t, err)
			for step := 1; step <= 6; step++ {
				i, j := rng.Intn(2), rng.Intn(2)
				value := []byte(fmt.Sprintf("item-%d", rng.Intn(1000)))
				account, err := f.adb.LoadAccount(addresses[i])
				require.NoError(t, err)
				require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(keys[j], value))
				require.NoError(t, f.adb.SaveAccount(account))
				expected[i][j] = bytes.Clone(value)
				root, err := f.adb.Commit()
				require.NoError(t, err)
				require.NoError(t, f.adb.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
				for x, addr := range addresses {
					current, err := f.adb.GetExistingAccount(addr)
					require.NoError(t, err)
					for y, key := range keys {
						actual, _, err := current.(state.UserAccountHandler).RetrieveValue(key)
						require.NoError(t, err)
						require.Equal(t, expected[x][y], actual, "seed=%d prefix=%d account=%d field=%d", seed, step, x, y)
						user := current.(state.UserAccountHandler)
						t.Logf("S6 seed=%d step=%d account=%x account_nonce=%d balance=%v key=%x value=%x root=%x journal=%d scope=ordinary-storage authority=TEST_ONLY",
							seed, step, addr, user.GetNonce(), user.GetBalance(), key, actual, root, f.adb.JournalLen())
					}
				}
				t.Logf("S6 seed=%d observation=%d account=%d field=%d value=%q", seed, step, i, j, value)
			}
		})
	}
}
