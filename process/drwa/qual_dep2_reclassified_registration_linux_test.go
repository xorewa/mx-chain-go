//go:build linux

package drwa

import (
	"bytes"
	"errors"
	"flag"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The child sees only an ordinary temporary filesystem. No real release,
// grant, principal, or usable admission manifest is read or created.
func TestDep2ReclassRegistrationFilesystem(t *testing.T) {
	parentNS, err := os.Readlink("/proc/self/ns/mnt")
	require.NoError(t, err)
	for _, mode := range []string{"writable", "missing-metadata", "invalid-metadata", "generic-record", "paired-metadata"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			release := filepath.Join(root, strings.TrimPrefix(registrationSourceRelease, "/"))
			require.NoError(t, os.MkdirAll(release, 0700))
			require.NoError(t, os.Mkdir(filepath.Join(root, "coverage"), 0700))
			if mode == "invalid-metadata" {
				// An intentionally invalid descriptor: contains no path,
				// digest, startup identity or authority.
				require.NoError(t, os.WriteFile(filepath.Join(release, "manifest.json"), []byte("{}"), 0600))
			}
			if mode == "generic-record" {
				records := filepath.Join(root, "ordinary")
				require.NoError(t, os.Mkdir(records, 0700))
				require.NoError(t, os.WriteFile(filepath.Join(records, "valid.json"), []byte(`{"label":"ordinary metadata"}`), 0600))
				require.NoError(t, os.WriteFile(filepath.Join(records, "bad.json"), []byte("{"), 0600))
				require.NoError(t, os.WriteFile(filepath.Join(records, "empty.json"), nil, 0600))
				require.NoError(t, os.WriteFile(filepath.Join(records, "large.json"), bytes.Repeat([]byte("x"), 4097), 0600))
			}
			args := []string{"-test.run=^TestDep2ReclassRegistrationFilesystemChild$", "-test.v"}
			coverDir := flag.Lookup("test.gocoverdir").Value.String()
			if testing.CoverMode() != "" && coverDir != "" {
				args = append(args, "-test.gocoverdir=/coverage")
			}
			cmd := exec.Command(os.Args[0], args...)
			cmd.Env = append(os.Environ(), "DEP2_RECLASS_ROOT="+root, "DEP2_RECLASS_MODE="+mode, "DEP2_RECLASS_PARENT_NS="+parentNS)
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Cloneflags:                 unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
				UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Geteuid(), Size: 1}},
				GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getegid(), Size: 1}},
				GidMappingsEnableSetgroups: false,
			}
			raw, err := cmd.CombinedOutput()
			if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOSYS) {
				t.Skipf("kernel does not allow isolated user/mount namespace: %v", err)
			}
			require.NoError(t, err, "%s", raw)
			require.Contains(t, string(raw), "PASS")
			t.Log(string(raw))
			if coverDir != "" && testing.CoverMode() != "" {
				// Preserve the exact runtime-generated coverage files from
				// the child so Go's standard test teardown sees both runs.
				childCoverage := filepath.Join(root, "coverage")
				files, err := os.ReadDir(childCoverage)
				require.NoError(t, err)
				require.NotEmpty(t, files)
				for _, file := range files {
					require.False(t, file.IsDir())
					require.True(t, strings.HasPrefix(file.Name(), "covmeta.") || strings.HasPrefix(file.Name(), "covcounters."))
					data, err := os.ReadFile(filepath.Join(childCoverage, file.Name()))
					require.NoError(t, err)
					dst := filepath.Join(coverDir, file.Name())
					if existing, err := os.ReadFile(dst); err == nil {
						require.Equal(t, existing, data)
					} else {
						require.True(t, os.IsNotExist(err), "%v", err)
						require.NoError(t, os.WriteFile(dst, data, 0600))
					}
				}
			}
		})
	}
}

// Change only the read-only attribute on a bind created by the isolated child.
// Legacy bind-remount replaces other per-mount flags; inherited locked flags
// (e.g. nosuid/nodev/noexec) must remain unchanged in a user namespace.
// mount_setattr is available on the native Linux and Ubuntu 24.04 CI kernels.
func dep2ReclassSetBindReadonly(t *testing.T, path string, readonly bool) {
	t.Helper()
	var before, after unix.Statfs_t
	require.NoError(t, unix.Statfs(path, &before))
	attributes := &unix.MountAttr{}
	if readonly {
		attributes.Attr_set = unix.MOUNT_ATTR_RDONLY
	} else {
		attributes.Attr_clr = unix.MOUNT_ATTR_RDONLY
	}
	require.NoError(t, unix.MountSetattr(unix.AT_FDCWD, path, 0, attributes))
	require.NoError(t, unix.Statfs(path, &after))
	want := before.Flags &^ unix.ST_RDONLY
	if readonly {
		want |= unix.ST_RDONLY
	}
	require.Equal(t, want, after.Flags, "only the read-only mount attribute may change")
	if readonly {
		// Independent kernel proof: even the namespace owner cannot create
		// a file on the fixture mount. This is not an access-mode simulation.
		probe := filepath.Join(path, ".dep2-readonly-probe")
		fd, err := unix.Open(probe, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0600)
		if fd >= 0 {
			require.NoError(t, unix.Close(fd))
		}
		require.ErrorIs(t, err, unix.EROFS)
		require.Equal(t, -1, fd)
	}
}

func TestDep2ReclassRegistrationFilesystemChild(t *testing.T) {
	root := os.Getenv("DEP2_RECLASS_ROOT")
	if root == "" {
		t.Skip("isolated subprocess only")
	}
	ns, err := os.Readlink("/proc/self/ns/mnt")
	require.NoError(t, err)
	require.NotEqual(t, os.Getenv("DEP2_RECLASS_PARENT_NS"), ns)
	require.NoError(t, unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	mode := os.Getenv("DEP2_RECLASS_MODE")
	path := filepath.Join(root, strings.TrimPrefix(registrationSourceRelease, "/"))
	if mode == "generic-record" {
		path = filepath.Join(root, "ordinary")
	}
	if mode != "writable" {
		require.NoError(t, unix.Mount(path, path, "", unix.MS_BIND, ""))
		if mode != "paired-metadata" {
			dep2ReclassSetBindReadonly(t, path, true)
		}
	}
	require.NoError(t, unix.Chroot(root))
	require.NoError(t, os.Chdir("/"))
	if mode == "paired-metadata" {
		dep2ReclassPairedMetadata(t)
		return
	}
	if mode == "generic-record" {
		dir, err := os.Open("/ordinary")
		require.NoError(t, err)
		defer dir.Close()
		info, err := registrationSourceStat(int(dir.Fd()))
		require.NoError(t, err)
		require.True(t, info.readonly)
		type ordinary struct {
			Label string `json:"label"`
		}
		var out ordinary
		raw, err := registrationSourceRecord(int(dir.Fd()), info.mount, "valid.json", &out)
		require.NoError(t, err)
		require.Equal(t, []byte(`{"label":"ordinary metadata"}`), raw)
		require.Equal(t, ordinary{Label: "ordinary metadata"}, out)
		for _, name := range []string{"bad.json", "empty.json", "large.json", "missing.json"} {
			out = ordinary{}
			raw, err = registrationSourceRecord(int(dir.Fd()), info.mount, name, &out)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			require.Nil(t, raw)
			require.Equal(t, ordinary{}, out)
		}
		return
	}
	// Every fixture is unadmitted, including the read-only directory:
	// the private interface must remain disabled and the role denied.
	_, lookupErr := os.Stat(registrationSourceRelease)
	require.NoError(t, lookupErr)
	actual, enabled, err := registrationPrivateContextRead()
	require.Equal(t, registrationPrivateContext{}, actual)
	require.False(t, enabled)
	if mode == "missing-metadata" {
		require.NoError(t, err)
	} else {
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	}
	role, err := (&registrationLocalSource{}).authorizeRegistrationRole(0, false, false)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Equal(t, privateRegistrationRole{}, role)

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
	require.ErrorIs(t, registrationPrivatePeer(peer, actual), ErrRegistrationAckUnavailable)
}
