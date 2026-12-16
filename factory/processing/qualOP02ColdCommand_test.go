//go:build drwa_op02_qualification

package processing

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

func TestQualOP02ColdCommandRefusesUnsealedInput(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "input.json")
	raw := []byte(`{"schema":"drwa-op02-cold-v1"}`)
	require.NoError(t, os.WriteFile(path, raw, 0600))
	pin := sha256.Sum256(raw)
	digest := hex.EncodeToString(pin[:])
	_, err := RunOP02ColdQualification(path, digest, int64(len(raw)))
	require.ErrorIs(t, err, errOP02ColdCopy, "missing selection and bounds refuse")
	_, err = RunOP02ColdQualification(path, digest, int64(len(raw)+1))
	require.ErrorIs(t, err, errOP02ColdCopy, "length drift refuses before reading")
	_, err = RunOP02ColdQualification(path, strings.Repeat("0", 64), int64(len(raw)))
	require.ErrorIs(t, err, errOP02ColdCopy, "hash drift refuses before native read")
	_, err = RunOP02ColdQualification(path, digest, 1<<20+1)
	require.ErrorIs(t, err, errOP02ColdCopy, "unbounded input refuses")
	link := filepath.Join(root, "link.json")
	require.NoError(t, os.Symlink(path, link))
	_, err = RunOP02ColdQualification(link, digest, int64(len(raw)))
	require.ErrorIs(t, err, errOP02ColdCopy, "symlinked input refuses")
}

func TestQualOP02ColdPinnedMemberRefusesDriftAndEscape(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "config"), []byte("approved"), 0600))
	approved := sha256.Sum256([]byte("approved"))
	member := op02ColdFile{Path: "config", SHA256: hex.EncodeToString(approved[:]), Bytes: 8}
	_, err := op02ColdPinnedPath(root, member)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(root, "config"), []byte("mutated!"), 0600))
	_, err = op02ColdPinnedPath(root, member)
	require.ErrorIs(t, err, errOP02ColdCopy)
	member.Path = "../config"
	_, err = op02ColdPinnedPath(root, member)
	require.ErrorIs(t, err, errOP02ColdCopy)
}

func TestQualOP02ColdReopenMustMatchEntireNativeObservation(t *testing.T) {
	first := op02ColdObservation{S: []byte{1}, ParentRoot: []byte{2}, SelectedMetaPredecessor: []byte{3},
		AccountProof: [][]byte{{4}}, DataProof: [][]byte{{5}}}
	second := first
	require.True(t, op02ColdSameObservation(first, second))
	second.ParentRoot = []byte{9}
	require.False(t, op02ColdSameObservation(first, second))
	second = first
	second.DataProof = [][]byte{{9}}
	require.False(t, op02ColdSameObservation(first, second))
}

func TestQualOP02ColdBudgetUsesInstalledAccessor(t *testing.T) {
	limits := config.DRWAInitialProgrammeLimits{Files: 1, FileBytes: 64, AggregateBytes: 4096,
		RecordBytes: 512, FieldBytes: 32, RoleBytes: 16, Members: 5,
		Records: 1, RetainedBytes: 700, NewRecordsPerEpoch: 1,
		AdmissionRole: []byte{1}, IndependentRole: []byte{2}}
	require.Equal(t, 700, op02ColdRetentionCap(limits, 4096, 512))
	require.Zero(t, op02ColdRetentionCap(limits, 8192, 512))
	require.Zero(t, op02ColdRetentionCap(limits, 4096, 256))
	limits.RetainedBytes = 0
	require.Zero(t, op02ColdRetentionCap(limits, 4096, 512))
}
