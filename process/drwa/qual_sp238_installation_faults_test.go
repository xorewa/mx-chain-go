package drwa

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-38: the installation of a programme's authority sets under a fault of
// the store at every read and account load it makes, on a node whose own
// bounds its codecs refuse, and with a time source over another store. In
// none of them is a set installed.
func TestQualSP238AuthorityInstallationUnderFaultsAndRefusedBounds(t *testing.T) {
	failure := errors.New("selected store fault")
	probe := sp238InstallationNew(t)
	both := [][]byte{probe.proof(0, 0, 2, 4), probe.proof(1, 0, 2, 4)}
	fault, restore := sp238Faulted(probe.w.store.qualNativeStore, failure)
	_, err := probe.owner.Install(probe.token, both, 1500)
	restore()
	require.NoError(t, err)
	reads, loads := fault.reads, fault.loads
	require.Greater(t, reads, 3)
	refused := 0
	for n := 1; n <= reads+loads; n++ {
		w := sp238InstallationNew(t)
		proofs := [][]byte{w.proof(0, 0, 2, 4), w.proof(1, 0, 2, 4)}
		journal := w.w.store.JournalLen()
		f, undo := sp238Faulted(w.w.store.qualNativeStore, failure)
		if n <= reads {
			f.failRead = n
		} else {
			f.failLoad = n - reads
		}
		_, installErr := w.owner.Install(w.token, proofs, 1500)
		undo()
		// Found by the mutation self-audit (block 1, M2): EVERY failed read
		// and load refuses the installation - a failure taken for "nothing
		// stored" would let it go on.
		require.Error(t, installErr, "fault %d of %d reads and %d loads", n, reads, loads)
		refused++
		// The refusal carries its cause (mutation self-audit, block 1): the
		// installation's own error joined with the store's failure.
		require.ErrorIs(t, installErr, ErrProgrammeAuthorityInstallation, "fault %d", n)
		require.ErrorIs(t, installErr, failure, "fault %d", n)
		require.NoError(t, w.w.store.RevertToSnapshot(journal), "fault %d", n)
		_, _, _, readErr := w.installed()
		require.Error(t, readErr, "fault %d: nothing is installed", n)
	}
	t.Logf("SP2-38_FAULTS installation: %d reads, %d loads, refused %d", reads, loads, refused)
	require.Greater(t, refused, reads/2)

	// A refusal without a cause is the installation's own error value.
	plain := sp238InstallationNew(t)
	_, err = plain.owner.Install(plain.token, [][]byte{plain.proof(0, 0, 2, 4), plain.proof(1, 0, 2, 4)}, 999)
	require.True(t, err == ErrProgrammeAuthorityInstallation, "less gas than the installation costs: %v", err)

	// A node whose member bound is below a set's five members: its codecs
	// refuse, and so does every installation.
	w := sp238InstallationNew(t)
	args := w.args()
	args.MaxMembers = 4
	narrow, err := NewProgrammeAuthorityInstallation(args)
	if err == nil {
		_, err = narrow.Install(w.token, [][]byte{w.proof(0, 0, 2, 4), w.proof(1, 0, 2, 4)}, 1500)
	}
	require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation)
	_, _, _, err = w.installed()
	require.Error(t, err)

	// Outside a block's evaluation there is no header time: nothing is
	// installed.
	ended := sp238InstallationNew(t)
	proofs := [][]byte{ended.proof(0, 0, 2, 4), ended.proof(1, 0, 2, 4)}
	ended.w.end()
	_, err = ended.owner.Install(ended.token, proofs, 1500)
	require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation)
	_, _, _, err = ended.installed()
	require.Error(t, err)

	// A time source over another node's store is refused at construction.
	other := sp238InstallationNew(t)
	args = w.args()
	args.Time = other.w.hook
	foreign, err := NewProgrammeAuthorityInstallation(args)
	require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation)
	require.Nil(t, foreign)
}
