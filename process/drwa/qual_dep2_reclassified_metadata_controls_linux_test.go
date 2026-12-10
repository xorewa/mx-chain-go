//go:build linux

package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Observe actual ordinary-file opens, never substitute a filesystem or a
// native supplier. IN_CLOSE_NOWRITE separates consecutive opens.
func dep2ReclassObservedOpens(t *testing.T, paths []string, run func()) []int {
	t.Helper()
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	require.NoError(t, err)
	defer unix.Close(fd)
	indices := make(map[int]int)
	for i, path := range paths {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			continue
		} else {
			require.NoError(t, err)
		}
		wd, err := unix.InotifyAddWatch(fd, path, unix.IN_OPEN|unix.IN_CLOSE_NOWRITE)
		require.NoError(t, err)
		indices[wd] = i
	}
	run()
	counts := make([]int, len(paths))
	buf := make([]byte, 4096)
	for {
		n, err := unix.Read(fd, buf)
		if err == unix.EAGAIN {
			return counts
		}
		require.NoError(t, err)
		require.Positive(t, n)
		for offset := 0; offset < n; {
			require.GreaterOrEqual(t, n-offset, unix.SizeofInotifyEvent)
			event := buf[offset:]
			wd := int(int32(binary.NativeEndian.Uint32(event[0:4])))
			mask := binary.NativeEndian.Uint32(event[4:8])
			length := int(binary.NativeEndian.Uint32(event[12:16]))
			require.Zero(t, mask&unix.IN_Q_OVERFLOW)
			i, ok := indices[wd]
			require.True(t, ok)
			if mask&unix.IN_OPEN != 0 {
				counts[i]++
			}
			offset += unix.SizeofInotifyEvent + length
			require.LessOrEqual(t, offset, n)
		}
	}
}

// This runs only inside the existing isolated test child. The control
// payload is an empty ordinary JSON object: no runtime, identity, grant or
// accepted admission exists. A successful decode is not an authorization.
func dep2ReclassPairedMetadata(t *testing.T) {
	const payload = "/ordinary/payload.json"
	const alias = "/ordinary/alias.json"
	require.NoError(t, os.Mkdir("/ordinary", 0700))
	require.NoError(t, os.Symlink(payload, alias))
	descriptor := filepath.Join(registrationSourceRelease, "manifest.json")

	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	left, right := os.NewFile(uintptr(pair[0]), "ordinary-peer"), os.NewFile(uintptr(pair[1]), "ordinary-other")
	defer left.Close()
	defer right.Close()
	conn, err := net.FileConn(left)
	require.NoError(t, err)
	defer conn.Close()
	peer, ok := conn.(*net.UnixConn)
	require.True(t, ok)
	_, err = peer.SyscallConn()
	require.NoError(t, err)

	// Only one independent fixture input differs from the control in
	// each case. The digest is computed from the payload, not supplied
	// as an admission or an invented role.
	type specimen struct {
		name, path, bytes                                 string
		writable, missing, invalidDescriptor, wrongDigest bool
		authOpens, contextOpens                           []int
		contextErr                                        error
	}
	control := specimen{name: "control", path: payload, bytes: "{}",
		authOpens: []int{1, 1}, contextOpens: []int{1, 2}}
	variants := []specimen{
		{name: "writable", path: payload, bytes: "{}", writable: true,
			authOpens: []int{0, 0}, contextOpens: []int{0, 0}, contextErr: ErrRegistrationAckUnavailable},
		{name: "missing descriptor", path: payload, bytes: "{}", missing: true,
			authOpens: []int{0, 0}, contextOpens: []int{0, 0}},
		{name: "missing path", path: payload, bytes: "{}", invalidDescriptor: true,
			authOpens: []int{1, 0}, contextOpens: []int{1, 0}, contextErr: ErrRegistrationAckUnavailable},
		{name: "alias", path: alias, bytes: "{}",
			authOpens: []int{1, 0}, contextOpens: []int{1, 0}, contextErr: ErrRegistrationAckUnavailable},
		{name: "digest mismatch", path: payload, bytes: "{}", wrongDigest: true,
			authOpens: []int{1, 1}, contextOpens: []int{1, 1}, contextErr: ErrRegistrationAckUnavailable},
		{name: "malformed JSON", path: payload, bytes: "{",
			authOpens: []int{1, 1}, contextOpens: []int{1, 2}, contextErr: ErrRegistrationAckUnavailable},
	}
	exercise := func(t *testing.T, s specimen) {
		t.Helper()
		dep2ReclassSetBindReadonly(t, registrationSourceRelease, false)
		require.NoError(t, os.WriteFile(payload, []byte(s.bytes), 0600))
		digest := sha256.Sum256([]byte(s.bytes))
		if s.wrongDigest {
			digest = sha256.Sum256([]byte("unrelated ordinary bytes"))
		}
		var raw []byte
		if s.invalidDescriptor {
			raw = []byte("{}")
		} else {
			raw, err = json.Marshal(map[string]string{"path": s.path, "sha256": hex.EncodeToString(digest[:])})
			require.NoError(t, err)
		}
		if s.missing {
			require.NoError(t, os.Remove(descriptor))
		} else {
			require.NoError(t, os.WriteFile(descriptor, raw, 0600))
		}
		if !s.writable {
			dep2ReclassSetBindReadonly(t, registrationSourceRelease, true)
		}
		paths := []string{descriptor, payload}
		if s.name == "control" {
			dir, err := os.Open(registrationSourceRelease)
			require.NoError(t, err)
			info, err := registrationSourceStat(int(dir.Fd()))
			require.NoError(t, err)
			var decoded map[string]string
			got, err := registrationSourceRecord(int(dir.Fd()), info.mount, "manifest.json", &decoded)
			require.NoError(t, err)
			require.Equal(t, raw, got)
			require.True(t, registrationPrivateDigest(decoded["path"], decoded["sha256"]))
			require.NoError(t, dir.Close())
			var ordinary registrationSourceManifest
			require.NoError(t, json.Unmarshal([]byte(s.bytes), &ordinary))
			require.Empty(t, ordinary.LifecycleRuntime)
			require.Empty(t, ordinary.Native.SHA)
		}
		require.Equal(t, s.authOpens, dep2ReclassObservedOpens(t, paths, func() {
			role, err := (&registrationLocalSource{}).authorizeRegistrationRole(0, false, false)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			require.Equal(t, privateRegistrationRole{}, role)
		}), "authorization must stop before any role grant")
		var actual registrationPrivateContext
		require.Equal(t, s.contextOpens, dep2ReclassObservedOpens(t, paths, func() {
			var enabled bool
			var err error
			actual, enabled, err = registrationPrivateContextRead()
			if s.contextErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, s.contextErr)
			}
			require.Equal(t, registrationPrivateContext{}, actual)
			require.False(t, enabled)
		}))
		require.Equal(t, s.contextOpens, dep2ReclassObservedOpens(t, paths, func() {
			require.ErrorIs(t, registrationPrivatePeer(peer, actual), ErrRegistrationAckUnavailable)
		}), "peer control cannot start authentication without an enabled context")
	}
	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			exercise(t, control)
			exercise(t, variant)
		})
	}
	// Separate L314 assertions from a later, deliberate refusal. This is
	// only an ordinary structural specimen; the operator record is invalid
	// in every case and there are no role grants or usable admission.
	t.Run("L314 boundary", func(t *testing.T) {
		operator := filepath.Join(registrationSourceRelease, "operator.json")
		dep2ReclassSetBindReadonly(t, registrationSourceRelease, false)
		require.NoError(t, os.WriteFile(operator, []byte("{"), 0600))
		ordinaryFile := "/ordinary/structural-control.txt"
		require.NoError(t, os.WriteFile(ordinaryFile, []byte("ordinary test specimen, not a native package"), 0600))
		data, err := os.ReadFile(ordinaryFile)
		require.NoError(t, err)
		sum := sha256.Sum256(data)
		var manifest registrationSourceManifest
		manifest.PackageRoot = filepath.Dir(ordinaryFile)
		manifest.Native.SHA = hex.EncodeToString(sum[:])
		accepted, err := json.Marshal(manifest)
		require.NoError(t, err)
		require.Empty(t, manifest.LifecycleRuntime)
		require.Empty(t, manifest.Roles)
		acceptedDigest := sha256.Sum256(accepted)

		// The path, digest and JSON parse must pass before the next
		// ordinary metadata file can be opened. Its malformed contents
		// then deny the request independently of L314.
		check := func(t *testing.T, raw []byte, digest [32]byte, wantOperatorOpens int) {
			t.Helper()
			dep2ReclassSetBindReadonly(t, registrationSourceRelease, false)
			require.NoError(t, os.WriteFile(payload, raw, 0600))
			encoded, err := json.Marshal(map[string]string{"path": payload, "sha256": hex.EncodeToString(digest[:])})
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(descriptor, encoded, 0600))
			dep2ReclassSetBindReadonly(t, registrationSourceRelease, true)
			opens := dep2ReclassObservedOpens(t, []string{descriptor, payload, operator}, func() {
				role, err := (&registrationLocalSource{}).authorizeRegistrationRole(0, false, false)
				require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
				require.Equal(t, privateRegistrationRole{}, role)
			})
			require.Equal(t, []int{1, 1, wantOperatorOpens}, opens)
		}
		t.Run("digest only", func(t *testing.T) {
			check(t, accepted, acceptedDigest, 1)
			mismatch := sha256.Sum256([]byte("unrelated ordinary bytes"))
			require.NotEqual(t, acceptedDigest, mismatch)
			check(t, accepted, mismatch, 0)
		})
		t.Run("JSON type only", func(t *testing.T) {
			check(t, accepted, acceptedDigest, 1)
			// Only one ordinary metadata field has an invalid type;
			// the digest follows those bytes and the later structural
			// fields still decode, so they cannot explain this refusal.
			malformed := bytes.Replace(accepted, []byte(`"lifecycle_runtime_sha256":""`), []byte(`"lifecycle_runtime_sha256":1`), 1)
			require.NotEqual(t, accepted, malformed)
			var partial registrationSourceManifest
			require.Error(t, json.Unmarshal(malformed, &partial))
			require.Equal(t, manifest.PackageRoot, partial.PackageRoot)
			require.Equal(t, manifest.Native.SHA, partial.Native.SHA)
			check(t, malformed, sha256.Sum256(malformed), 0)
		})
	})
}
