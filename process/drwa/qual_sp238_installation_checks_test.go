package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Found by the mutation self-audit (block 1, M2): single checks of the
// programme authority installation and of the reader of installed sets whose
// removal changed no test's outcome, because the call was refused a few lines
// later for another reason. Each is now asserted as refused AT ITS OWN CHECK:
// a refusal without a cause is the installation's bare error value, and a
// later refusal would carry a cause.
func TestQualSP238AuthorityInstallationRefusesAtItsOwnChecks(t *testing.T) {
	bare := func(label string, err error) {
		t.Helper()
		require.True(t, err == ErrProgrammeAuthorityInstallation, "%s: the bare error of that check, got %v", label, err)
	}
	good := func(w *sp238Installation) [][]byte { return [][]byte{w.proof(0, 0, 2, 4), w.proof(1, 0, 2, 4)} }

	// A token identifier that is not a token's: refused before any read.
	w := sp238InstallationNew(t)
	for _, token := range [][]byte{nil, []byte("token-abcdef"), []byte("TOKEN"), append(bytes.Clone(w.token), 'x')} {
		_, err := w.owner.Install(token, good(w), 1500)
		bare("an identifier that is not a token's", err)
	}

	// A node of another network: the token's consumed intent names this
	// world's domain, not the node's.
	w = sp238InstallationNew(t)
	args := w.args()
	args.Domain = func() []byte { return []byte("another-domain") }
	other, err := NewProgrammeAuthorityInstallation(args)
	require.NoError(t, err)
	_, err = other.Install(w.token, good(w), 1500)
	bare("a node of another network", err)
	_, _, _, err = w.installed()
	require.Error(t, err, "nothing is installed")

	// A proof whose window fields are not eight bytes each: refused, and
	// never read as a number (a shorter field would not hold one).
	for _, field := range []int{9, 10} {
		for _, width := range []int{0, 7, 9} {
			w = sp238InstallationNew(t)
			message := qualA38Split(w.message(0, w.token, 950, 1040))
			message[field] = append(make([]byte, 0, 9), bytes.Repeat([]byte{1}, width)...)
			proofs := [][]byte{qualA38Envelope(qualRecordFrame(message...), w.keys[0], 0, 2, 4), w.proof(1, 0, 2, 4)}
			var installErr error
			require.NotPanics(t, func() { _, installErr = w.owner.Install(w.token, proofs, 1500) }, "field %d of %d bytes", field, width)
			bare("a window field that is not eight bytes", installErr)
		}
	}
}

// The reader of a token's installed sets, at its own checks, on planted
// records: a token with nothing installed; a token record whose set body is
// gone; a set body stored under another set's hash. And every store failure
// of the reader is a refusal that carries the failure.
func TestQualSP238InstalledAuthoritySetsReaderRefusesAtItsOwnChecks(t *testing.T) {
	read := func(w *sp238Installation, token []byte) error {
		_, _, _, err := InstalledProgrammeAuthoritySets(w.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 2048, 64, 8, token)
		return err
	}
	bare := func(label string, err error) {
		t.Helper()
		require.True(t, err == ErrProgrammeAuthorityInstallation, "%s: the bare error of that check, got %v", label, err)
	}
	install := func() *sp238Installation {
		w := sp238InstallationNew(t)
		_, err := w.owner.Install(w.token, [][]byte{w.proof(0, 0, 2, 4), w.proof(1, 0, 2, 4)}, 1500)
		require.NoError(t, err)
		require.NoError(t, read(w, w.token), "control: the installed sets are read")
		return w
	}

	w := sp238InstallationNew(t)
	bare("a token with nothing installed", read(w, w.token))
	bare("an identifier that is not a token's", read(w, []byte("token")))

	// The first set's body is gone.
	w = install()
	_, hashes, _, err := w.installed()
	require.NoError(t, err)
	require.Len(t, hashes, 2)
	sp238Put(t, w.w.store, append([]byte(programmeAuthoritySetPrefix), hashes[0]...), nil)
	bare("a token record whose set body is gone", read(w, w.token))

	// The second set's body under the first set's hash: each body is a set,
	// but not the set its key names.
	w = install()
	bodies, hashes, _, err := w.installed()
	require.NoError(t, err)
	sp238Put(t, w.w.store, append([]byte(programmeAuthoritySetPrefix), hashes[0]...), bodies[1])
	bare("a set body stored under another set's hash", read(w, w.token))

	// Store failures: every read and every load of the reader, failed once.
	failure := errors.New("selected store fault")
	probe := install()
	fault, restore := sp238Faulted(probe.w.store.qualNativeStore, failure)
	require.NoError(t, read(probe, probe.token))
	restore()
	reads, loads := fault.reads, fault.loads
	require.Greater(t, reads, 2)
	for n := 1; n <= reads+loads; n++ {
		w = install()
		f, undo := sp238Faulted(w.w.store.qualNativeStore, failure)
		if n <= reads {
			f.failRead = n
		} else {
			f.failLoad = n - reads
		}
		readErr := read(w, w.token)
		undo()
		require.ErrorIs(t, readErr, ErrProgrammeAuthorityInstallation, "fault %d of %d reads and %d loads", n, reads, loads)
		require.ErrorIs(t, readErr, failure, "fault %d", n)
	}
}
