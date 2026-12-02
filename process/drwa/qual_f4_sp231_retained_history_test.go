package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Preserve exact currentness/terminal history through the original native
// withdrawal and unused cancellation transactions and a committed reopen.
// No unapproved re-admission purpose, successor or migration is constructed.
func TestQualF4SP231StrictHistoryAfterRestart(t *testing.T) {
	verifyReopen := func(t *testing.T, store *qualNativeStore, keys [][]byte) {
		t.Helper()
		expected := map[string][]byte{}
		for _, key := range keys {
			expected[string(key)] = bytes.Clone(qualRegistryValue(t, store, string(key)))
			require.NotEmpty(t, expected[string(key)])
		}
		root, err := store.Commit()
		require.NoError(t, err)
		require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		reopened := store
		for key, raw := range expected {
			require.Equal(t, raw, qualRegistryValue(t, reopened, key))
		}
		after, err := reopened.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Zero(t, reopened.JournalLen())
	}
	t.Run("withdrawal", func(t *testing.T) {
		w := sp238WithdrawalNew(t, 0, nil, nil)
		w.arm(4000000)
		key := func(kind string, id []byte) []byte {
			return append([]byte(scopedAdmissionPrefix+kind+"@"), id...)
		}
		standing := key("standing", qualScopedHash("STANDING", w.scope, w.ctx.issuer))
		current := key("current", qualScopedHash("SCOPE", w.scope))
		beforeCurrent := bytes.Clone(w.system(current))
		beforeIntent := bytes.Clone(w.stored())
		code, err := w.run()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		require.Equal(t, w.decision, w.system(key("decision", w.id)))
		require.Equal(t, w.decision, w.system(key("withdrawn", w.id)))
		require.Equal(t, []byte{0, 0, 0, 0, 0, 0, 0, 1}, w.system(standing))
		require.Equal(t, beforeCurrent, w.system(current))
		require.Equal(t, beforeIntent, w.stored())
		verifyReopen(t, w.w.store.qualNativeStore, [][]byte{
			key("decision", w.id), key("withdrawn", w.id), standing, current, key("version", w.outer),
			append([]byte(registrationIntentPrefix), w.ctx.intentID...),
			[]byte(scopedAdmissionPrefix + "budget"), []byte(scopedAdmissionPrefix + "exempt"),
		})
	})
	t.Run("unused intent cancellation", func(t *testing.T) {
		w := sp238CancellationNew(t, 0, nil, nil)
		w.armCancellation(3000000)
		code, err := w.run()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		require.Equal(t, qualRecordFrame(w.ctx.intentBody, []byte("CANCELLED"), nil), w.stored())
		verifyReopen(t, w.w.store.qualNativeStore, [][]byte{
			append([]byte(registrationIntentPrefix), w.ctx.intentID...),
			[]byte(scopedAdmissionPrefix + "budget"),
		})
	})
}
