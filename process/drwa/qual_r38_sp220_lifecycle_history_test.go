package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Native LRC seal/OPEN component with existing explicit readiness and
// authority test supplier. The observations below are retained storage,
// not actual all-shard effectivity, admission, or issuance.
func TestQualR38SP220PositiveLifecycleHistory(t *testing.T) {
	x := qualSetupLifecycleNew(t)
	t.Cleanup(x.f.x.f.end)
	store, boundary := x.f.x.f.store, x.f.x.f.boundary
	commit := func() []byte {
		t.Helper()
		roots, _, err := boundary.Commit()
		require.NoError(t, err)
		require.Len(t, roots, 1)
		return bytes.Clone(roots[0])
	}
	reconstruct := func() {
		t.Helper()
		var err error
		boundary, err = NewRollbackContainment(store)
		require.NoError(t, err)
		x.f.x.f.boundary = boundary
		x.f.r, err = newCurrentLifecycleReader(x.f.r.current, boundary, x.f.x.f.hook, x.f.r.coordinator)
		require.NoError(t, err)
		x.s, err = newSetupLifecycle(x.f.r, x.ph, x.h)
		require.NoError(t, err)
	}
	roots := [][]byte{commit()}
	reconstruct()
	require.NoError(t, x.advance("SETUP_SEALED", "READY"))
	roots = append(roots, commit())
	reconstruct()
	require.NoError(t, x.advance("OPEN", "SEALED", "QUIESCENCE"))
	roots = append(roots, commit())
	require.NotEqual(t, roots[0], roots[1])
	require.NotEqual(t, roots[1], roots[2])

	expected := []string{"SETUP", "SETUP_SEALED", "OPEN"}
	token := []byte("TOKEN-abcdef")
	check := func(c *registrationRecords, gen int) {
		t.Helper()
		account, err := c.state.systemAccount()
		require.NoError(t, err)
		epoch, phase, raw, err := lifecycleSealRead(c, account, token)
		require.NoError(t, err)
		require.EqualValues(t, 1, epoch)
		require.Equal(t, expected[gen], phase)
		require.Equal(t, qualRecordFrame(token, qualA38U64(1), []byte(expected[gen])), raw)
		hash, err := lifecycleSealCEB(c, account, token, 1)
		require.NoError(t, err)
		require.Equal(t, x.f.hash, hash)
		require.NoError(t, x.f.read(func(v lifecycleReadView) (*vmcommon.VMOutput, error) {
			require.Equal(t, expected[gen], v.lifecycle)
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
		}))
		root, err := store.RootHash()
		require.NoError(t, err)
		require.Equal(t, roots[gen], root)
		require.Zero(t, store.JournalLen())
	}
	for _, gen := range []int{2, 0, 1, 2} {
		require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[gen])))
		reconstruct()
		check(x.f.r.current.codec, gen)
		check(sp238SCodec(t, store), gen)
	}
}
