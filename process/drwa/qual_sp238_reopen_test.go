package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
)

// K.13 K34: after the store is committed and reopened at the committed root,
// the registration's records are as the registration left them — the intent
// CONSUMED for exactly its token, the association with the exact intent body
// and the manager, the registry count — and the same original presented
// again registers nothing: the intent is not reopened and no second
// identifier is allocated.
func TestQualSP238RegistrationSurvivesAReopenAndIsNotRepeated(t *testing.T) {
	r := sp238RegistrationNew(t, 1000, nil)
	r.install()
	code, err := r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	read := func() (status string, token, association []byte, count uint64) {
		records, e := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
		require.NoError(t, e)
		intent, e := records.intent(r.ctx.intentID)
		require.NoError(t, e)
		return intent.status, intent.tokenID, r.system(append([]byte(registrationAssociationPrefix), intent.tokenID...)), r.count()
	}
	status, token, association, count := read()
	require.Equal(t, "CONSUMED", status)
	require.NotEmpty(t, association)
	require.EqualValues(t, 1, count)

	root, err := r.w.store.Commit()
	require.NoError(t, err)
	require.NoError(t, r.w.store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	reopened, err := r.w.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, reopened, "the whole state, by its root")
	reopenedStatus, reopenedToken, reopenedAssociation, reopenedCount := read()
	require.Equal(t, status, reopenedStatus)
	require.Equal(t, token, reopenedToken)
	require.Equal(t, association, reopenedAssociation, "the association with the exact intent body and manager")
	require.Equal(t, count, reopenedCount)
	require.Equal(t, qualRecordFrame(token, r.ctx.intentID, r.ctx.intentHash, r.ctx.intentBody, ReservedManagerAddress()), reopenedAssociation)

	// The same original again, over the reopened state.
	again, againErr := r.run()
	t.Logf("SP2-38_REOPEN the same original after the reopen: code=%s err=%v", again, againErr)
	// An ordinary denial: a user error and no processing error.
	require.NoError(t, againErr)
	require.Equal(t, vmcommon.UserError, again)
	require.Len(t, r.w.candidate.view.added, 1, "the candidate holds the one token of the registration, no second one")
	finalStatus, finalToken, finalAssociation, finalCount := read()
	require.Equal(t, "CONSUMED", finalStatus, "not reopened")
	require.Equal(t, token, finalToken, "no second identifier")
	require.Equal(t, association, finalAssociation)
	require.EqualValues(t, 1, finalCount)
}
