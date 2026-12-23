//go:build linux

package drwa

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestRegistrationAckPrivateRoleShape(t *testing.T) {
	// Exact ordinary original-role labels and observer destinations only;
	// no process grants, service, native evidence or transactions are made.
	var roles []registrationSourceRole
	for i, dest := range []string{"0", "1", "2", "metachain"} {
		roles = append(roles, registrationSourceRole{
			ID:   fmt.Sprintf("observer%d", i),
			Argv: []string{"./node", "-destination-shard-as-observer", dest, "-rest-api-interface", fmt.Sprintf("127.0.0.1:%d", 10000+i)},
		})
	}
	role, port, err := registrationSourceSelect(roles, core.MetachainShardId)
	require.NoError(t, err)
	require.Equal(t, "observer3", role.ID)
	require.Equal(t, 10003, port)
	role, port, err = registrationSourceSelect(roles, 1)
	require.NoError(t, err)
	require.Equal(t, "observer1", role.ID)
	require.Equal(t, 10001, port)
	_, _, err = registrationSourceSelect(roles[:3], 1)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	_, _, err = registrationSourceSelect(roles, 4)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, registrationSourceFlag(role.Argv, "-working-directory"))
}

func TestRegistrationAckPrivateActualFileAndProcessMetadata(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ordinary-record.txt")
	raw := []byte("ordinary local unit fixture")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	require.True(t, registrationPrivateDigest(path, digest))
	require.False(t, registrationPrivateDigest(filepath.Join(dir, "absent"), digest))
	require.False(t, registrationPrivateDigest(path, ""))
	ticks, err := registrationSourceTicks("/proc/self")
	require.NoError(t, err)
	require.Positive(t, ticks)
	_, err = registrationSourceTicks(filepath.Join(dir, "absent"))
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	mount, err := registrationSourceDirectory(dir)
	require.NoError(t, err)
	require.Positive(t, mount.mount)
	_, err = registrationSourceDirectory(filepath.Join(dir, "absent"))
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	// Digest decoding here is metadata only, not a proof or identifier.
	value, err := registrationHex(digest, sha256.Size)
	require.NoError(t, err)
	require.Equal(t, sum[:], value)
	// Ordinary coordinate DTO only: the finalized header can be newer than
	// the last settled executed result. This is not a witness fixture.
	var before registrationFinalRead
	before.Info.Nonce = 9
	before.Info.Hash = digest
	root := sha256.Sum256([]byte("ordinary root metadata"))
	before.Info.Root = hex.EncodeToString(root[:])
	coordinates, err := registrationCurrentCoordinates(before, 11)
	require.NoError(t, err)
	require.Equal(t, uint64(9), coordinates.nonce)
	require.Equal(t, sum[:], coordinates.hash)
	require.Equal(t, root[:], coordinates.root)
	_, err = registrationCurrentCoordinates(before, 8)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	before.Info.Root = ""
	_, err = registrationCurrentCoordinates(before, 11)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	_, err = registrationHex("", sha256.Size)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
}

func TestY11RegistrationPrivateDigestReadCause(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "removed-private-input")
	ok, err := registrationPrivateDigestRead(missing, "")
	require.False(t, ok)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.True(t, errors.Is(err, os.ErrNotExist))
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))

	path := filepath.Join(dir, "manifest.json")
	require.NoError(t, os.WriteFile(path, []byte("fixture"), 0600))
	wrong, err := registrationPrivateDigestRead(path, "wrong-digest")
	require.NoError(t, err)
	require.False(t, wrong, "a present but mismatched file is a deterministic refusal")
}

func TestQualY05RegistrationPrivateDigestRejectsUnsafeAndUnreadableInputs(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "sealed-input")
	require.NoError(t, os.WriteFile(file, []byte("SYNTHETIC-FIXTURE"), 0o600))

	for _, path := range []string{file + "/../sealed-input", "relative-input"} {
		ok, err := registrationPrivateDigestRead(path, "")
		require.False(t, ok)
		require.NoError(t, err, "an inadmissible path is a deterministic refusal")
	}
	link := filepath.Join(dir, "linked-input")
	require.NoError(t, os.Symlink(file, link))
	for _, path := range []string{link, dir} {
		ok, err := registrationPrivateDigestRead(path, "")
		require.False(t, ok)
		require.NoError(t, err, "a link or directory is not an admitted sealed file")
	}

	// procfs reports this as a regular file, but its unmapped first byte
	// cannot be read. The actual local read cause must survive classification.
	ok, err := registrationPrivateDigestRead(fmt.Sprintf("/proc/%d/mem", os.Getpid()), "")
	require.False(t, ok)
	require.ErrorIs(t, err, syscall.EIO)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
