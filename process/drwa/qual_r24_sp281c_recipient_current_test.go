package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"

	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Use the existing labelled shard fixture, its real current CEB reader and
// native rollback owner. The independent bounds/current position supplier
// is not present in this specimen; no credit or result is admitted.
func TestQualR24SP281CRecipientCurrentRead(t *testing.T) {
	w := sp241SNewOn(t, 0, "preserve-and-close", "OPEN")
	account, err := w.n.store.LoadAccount(w.holder)
	require.NoError(t, err)
	require.NoError(t, w.n.store.SaveAccount(account))
	w.commit()
	current, err := NewNativeDirectPositionContext(w.setup, w.a)
	require.NoError(t, err)
	owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: w.setup, Holder: w.a, Current: current}}
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{w.n.store}, nativeOwned: true}
	reader, err := w.setup.currentLifecycleInBoundary(boundary)
	require.NoError(t, err)
	for _, tc := range []struct {
		name     string
		selected nativeValueOriginal
	}{
		{"no holder", nativeValueOriginal{header: w.n.context, token: []byte(sp238SToken)}},
		{"no current token", nativeValueOriginal{header: w.n.context, token: []byte("ABSENT-abcdef"), destination: w.holder}},
		{"current token without position owner", nativeValueOriginal{header: w.n.context, token: []byte(sp238SToken), destination: w.holder}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, journal := qualSP224State(t, w.n.store)
			var observed nativeRecipientCurrentBinding
			err := boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				var e error
				observed, e = owner.recipientCurrentBinding(op, reader, tc.selected)
				return nil, e
			})
			require.Error(t, err)
			require.Empty(t, observed.position.token)
			after, afterJournal := qualSP224State(t, w.n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

// A labelled test supplier of the position-reader DTO only. It independently
// reuses the real committed dependency reader and is never installed as a
// route or holder authority; its local-setup admission method refuses.
type r24SyntheticPositionRead struct {
	gate    *LocalDependencyGate
	token   []byte
	epoch   uint64
	version core.TrieNodeVersion
}

func (r *r24SyntheticPositionRead) IsInterfaceNil() bool { return r == nil }
func (r *r24SyntheticPositionRead) VerifyLocalSetupState(*HeaderTimeContext, lifecycleReadView, []byte, []byte) error {
	return errSetupLocalState
}
func (r *r24SyntheticPositionRead) CurrentDirectPositionBinding(_ *HeaderTimeContext, token []byte) (positionTransferBinding, error) {
	if !bytes.Equal(token, r.token) {
		return positionTransferBinding{}, errDirectHolderRoute
	}
	hash, _, err := r.gate.VerifyCurrentEpoch(token, r.epoch)
	if err != nil {
		return positionTransferBinding{}, err
	}
	return positionTransferBinding{token: bytes.Clone(token), epoch: r.epoch, cebHash: hash,
		maxLegs: 1, maxKeys: 2, leafVersion: &r.version}, nil
}

func TestQualR24SP281CRecipientCurrentDetachedRead(t *testing.T) {
	w := sp241SNewOn(t, 0, "preserve-and-close", "OPEN")
	account, err := w.n.store.LoadAccount(w.holder)
	require.NoError(t, err)
	require.NoError(t, w.n.store.SaveAccount(account))
	w.commit()
	token := []byte(sp238SToken)
	hash, deps, err := w.n.gate.VerifyCurrentEpoch(token, 1)
	require.NoError(t, err)
	supplier := &r24SyntheticPositionRead{gate: w.n.gate, token: token, epoch: 1}
	owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: w.setup, Holder: w.a, Current: supplier}}
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{w.n.store}, nativeOwned: true}
	reader, err := w.setup.currentLifecycleInBoundary(boundary)
	require.NoError(t, err)
	root, journal := qualSP224State(t, w.n.store)
	var observed nativeRecipientCurrentBinding
	require.NoError(t, boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		var e error
		observed, e = owner.recipientCurrentBinding(op, reader, nativeValueOriginal{
			header: w.n.context, token: token, destination: w.holder,
		})
		return nil, e
	}))
	require.Equal(t, uint64(1), observed.epoch)
	require.Equal(t, hash, observed.hash)
	require.Equal(t, deps, observed.dependencies)
	require.Equal(t, token, observed.position.token)
	require.Equal(t, 1, observed.position.maxLegs)
	require.Equal(t, 2, observed.position.maxKeys)
	require.NotNil(t, observed.position.leafVersion)
	*observed.position.leafVersion = core.TrieNodeVersion(1)
	require.Equal(t, core.TrieNodeVersion(0), supplier.version)
	after, afterJournal := qualSP224State(t, w.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
