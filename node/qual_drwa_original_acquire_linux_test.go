package node

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// The original start-up acquisition decides from real mounts: the working
// directory and the database parent on one read-only mount, the store on its
// own writable mount, the release directory at a fixed absolute path on a
// read-only mount, the process identity from /proc. These tests build exactly
// those mounts in a private mount namespace of one locked thread, as the
// host's launcher builds them for a node, and call the real functions on that
// thread. Every expected value (mount, device and inode identifiers, process
// identity, the canonical grant text) is produced here, independently of the
// functions under test.
//
// The namespace needs the capability the test job's own namespace gives
// (unshare --user --map-root-user). Without it the tests are skipped with
// that reason; with it a failure to build the mounts is a test failure.

func originalNamespace(t *testing.T, body func(a *assert.Assertions)) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs the test job's user namespace (unshare --user --map-root-user): mounts cannot be built")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Never unlocked: the thread, and with it the mount namespace, ends
		// with this goroutine and is not reused by the runtime.
		runtime.LockOSThread()
		a := assert.New(t)
		if !a.NoError(unix.Unshare(unix.CLONE_NEWNS)) ||
			!a.NoError(unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")) {
			return
		}
		body(a)
	}()
	<-done
}

func originalTmpfs(a *assert.Assertions, path string) bool {
	return a.NoError(os.MkdirAll(path, 0o700), path) && a.NoError(unix.Mount("tmpfs", path, "tmpfs", 0, "mode=0700"), path)
}

func originalReadOnly(a *assert.Assertions, path string) bool {
	return a.NoError(unix.Mount("", path, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, ""), path)
}

// originalIdentifiers reads device, inode and mount identifier of a path.
func originalIdentifiers(a *assert.Assertions, path string) (device, inode, mount uint64) {
	var st unix.Stat_t
	a.NoError(unix.Stat(path, &st))
	var sx unix.Statx_t
	a.NoError(unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_MNT_ID, &sx))
	return uint64(st.Dev), uint64(st.Ino), sx.Mnt_id
}

type originalWorld struct {
	role, store string
	cfg         *config.Configs
}

const originalChain = "qualification"

// newOriginalWorld builds the working directory mount and the release mount,
// both still writable, and the store mount unless storeMount is false.
func newOriginalWorld(a *assert.Assertions, base string, storeMount bool) *originalWorld {
	w := &originalWorld{role: filepath.Join(base, "validator0")}
	w.store = filepath.Join(w.role, "db", originalChain)
	if !originalTmpfs(a, w.role) || !a.NoError(os.MkdirAll(w.store, 0o700)) {
		return nil
	}
	if storeMount && !originalTmpfs(a, w.store) {
		return nil
	}
	if !originalTmpfs(a, "/opt") || !originalTmpfs(a, originalReleaseDirectory) {
		return nil
	}
	w.cfg = &config.Configs{
		FlagsConfig:    &config.ContextFlagsConfig{WorkingDir: w.role, DbDir: w.role},
		GeneralConfig:  &config.Config{StoragePruning: config.StoragePruningConfig{NumActivePersisters: 4}},
		ImportDbConfig: &config.ImportDbConfig{},
		DRWAInitialProgrammeStartup: &config.DRWAInitialProgrammeStartup{
			RecordDigest: [32]byte{1}, ReleaseWait: 2 * time.Second, ReleaseMaxBytes: 4096, OriginalDatabasePath: w.store,
		},
	}
	w.cfg.GeneralConfig.GeneralSettings.ChainID = originalChain
	w.cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity = &config.DRWADeploymentIdentityConfig{SHA256: "identity digest"}
	return w
}

// originalGrantText is the canonical grant of this process for the world, as
// the host publishes it: declared field order, two-space indentation, a
// terminal line feed. change edits the text before it is returned.
func (w *originalWorld) grantText(a *assert.Assertions) string {
	device, inode, mount := originalIdentifiers(a, w.store)
	_, _, release := originalIdentifiers(a, originalReleaseDirectory)
	raw, err := os.ReadFile("/proc/self/stat")
	a.NoError(err)
	fields := bytes.Fields(raw[bytes.LastIndexByte(raw, ')')+1:])
	link := func(name string) string {
		target, linkErr := os.Readlink("/proc/self/ns/" + name)
		a.NoError(linkErr)
		return target
	}
	return fmt.Sprintf(`{
  "backing_path": %q,
  "backing_mount_id": %d,
  "chain_id": %q,
  "deployment_identity_sha256": "identity digest",
  "device": %d,
  "inode": %d,
  "release_mount_id": %d,
  "role": "validator0",
  "subject": {
    "gid": %d,
    "mountns": %q,
    "netns": %q,
    "pid": %d,
    "pidns": %q,
    "start_ticks": %s,
    "uid": %d,
    "userns": %q
  },
  "startup_record_sha256": "0100000000000000000000000000000000000000000000000000000000000000"
}
`, w.store, mount, originalChain, device, inode, release, os.Getegid(), link("mnt"), link("net"), os.Getpid(), link("pid"),
		fields[19], os.Geteuid(), link("user"))
}

// seal makes the world what the host hands to the node: the grant published
// (unless text is empty), the release and the working mounts read-only.
func (w *originalWorld) seal(a *assert.Assertions, text string) bool {
	if text != "" && !a.NoError(os.WriteFile(filepath.Join(originalReleaseDirectory, "validator0.json"), []byte(text), 0o600)) {
		return false
	}
	return originalReadOnly(a, originalReleaseDirectory) && originalReadOnly(a, w.role)
}

// refused requires the refusal, no acquisition, and a store left empty.
func (w *originalWorld) refused(a *assert.Assertions, label string) {
	acquired, err := acquireDRWAOriginal(w.cfg)
	a.ErrorIs(err, drwa.ErrDeploymentIdentity, label)
	a.Nil(acquired, label)
	a.False(drwaOriginalProcessAcquired.Load(), label)
	if entries, readErr := os.ReadDir(w.store); readErr == nil {
		a.Empty(entries, label)
	}
}

func TestQualDRWAOriginalAcquisitionOnTheHostsMounts(t *testing.T) {
	base := t.TempDir()
	originalNamespace(t, func(a *assert.Assertions) {
		defer drwaOriginalProcessAcquired.Store(false)
		next := 0
		world := func(storeMount bool) *originalWorld {
			next++
			return newOriginalWorld(a, filepath.Join(base, strconv.Itoa(next)), storeMount)
		}

		// The exact arrangement with the exact grant: acquired, once.
		w := world(true)
		if w == nil || !w.seal(a, w.grantText(a)) {
			return
		}
		device, inode, mount := originalIdentifiers(a, w.store)
		acquired, err := acquireDRWAOriginal(w.cfg)
		if !a.NoError(err) {
			return
		}
		a.Equal(w.store, acquired.path)
		a.Equal(originalMount{device: device, inode: inode, mount: mount, readonly: false}, acquired.store)
		a.True(drwaOriginalProcessAcquired.Load())
		again, err := acquireDRWAOriginal(w.cfg)
		a.ErrorIs(err, drwa.ErrDeploymentIdentity, "the process acquires its role once")
		a.Nil(again)
		// The runner consumes it once, and only while the store is the empty
		// store that was acquired.
		a.NoError(acquired.consume())
		a.ErrorIs(acquired.consume(), drwa.ErrDeploymentIdentity)
		a.NoError(recheckOriginalStore(acquired))
		a.NoError(os.WriteFile(filepath.Join(w.store, "written"), []byte{1}, 0o600))
		a.ErrorIs(recheckOriginalStore(acquired), drwa.ErrDeploymentIdentity, "a store that is no longer empty")
		a.NoError(os.Remove(filepath.Join(w.store, "written")))
		a.NoError(unix.Unmount(w.store, unix.MNT_DETACH))
		a.ErrorIs(recheckOriginalStore(acquired), drwa.ErrDeploymentIdentity, "another directory under the acquired path")
		drwaOriginalProcessAcquired.Store(false)

		// Each departure from the arrangement, alone.
		for _, c := range []struct {
			label      string
			storeMount bool
			prepare    func(w *originalWorld) bool
		}{
			{"another database path in the start-up record", true, func(w *originalWorld) bool {
				w.cfg.DRWAInitialProgrammeStartup.OriginalDatabasePath = w.store + "x"
				return w.seal(a, w.grantText(a))
			}},
			{"a writable working directory", true, func(w *originalWorld) bool {
				return a.NoError(os.WriteFile(filepath.Join(originalReleaseDirectory, "validator0.json"), []byte(w.grantText(a)), 0o600)) &&
					originalReadOnly(a, originalReleaseDirectory)
			}},
			{"the database parent on another mount", true, func(w *originalWorld) bool {
				// The parent becomes a mount of its own, with the store inside it.
				parent := filepath.Dir(w.store)
				return a.NoError(unix.Unmount(w.store, unix.MNT_DETACH)) && originalTmpfs(a, parent) &&
					originalTmpfs(a, w.store) && originalReadOnly(a, parent) && w.seal(a, w.grantText(a))
			}},
			{"a writable database parent on another mount", true, func(w *originalWorld) bool {
				parent := filepath.Dir(w.store)
				return a.NoError(unix.Unmount(w.store, unix.MNT_DETACH)) && originalTmpfs(a, parent) &&
					originalTmpfs(a, w.store) && w.seal(a, w.grantText(a))
			}},
			{"the store on the parent's mount", false, func(w *originalWorld) bool { return w.seal(a, w.grantText(a)) }},
			{"a read-only store", true, func(w *originalWorld) bool {
				return w.seal(a, w.grantText(a)) && originalReadOnly(a, w.store)
			}},
			{"a store that is not empty", true, func(w *originalWorld) bool {
				return a.NoError(os.WriteFile(filepath.Join(w.store, "left"), []byte{1}, 0o600)) && w.seal(a, w.grantText(a))
			}},
			{"no release directory", true, func(w *originalWorld) bool {
				return a.NoError(unix.Unmount(originalReleaseDirectory, unix.MNT_DETACH)) &&
					a.NoError(os.Remove(originalReleaseDirectory)) && originalReadOnly(a, w.role)
			}},
			{"a writable release directory", true, func(w *originalWorld) bool {
				return a.NoError(os.WriteFile(filepath.Join(originalReleaseDirectory, "validator0.json"), []byte(w.grantText(a)), 0o600)) &&
					originalReadOnly(a, w.role)
			}},
			{"a release wait that has already passed", true, func(w *originalWorld) bool {
				w.cfg.DRWAInitialProgrammeStartup.ReleaseWait = time.Nanosecond
				return w.seal(a, w.grantText(a))
			}},
			{"no grant before the deadline", true, func(w *originalWorld) bool {
				w.cfg.DRWAInitialProgrammeStartup.ReleaseWait = 70 * time.Millisecond
				return w.seal(a, "")
			}},
			{"the grant of another role", true, func(w *originalWorld) bool {
				return a.NoError(os.WriteFile(filepath.Join(originalReleaseDirectory, "observer0.json"), []byte(w.grantText(a)), 0o600)) &&
					func() bool {
						w.cfg.DRWAInitialProgrammeStartup.ReleaseWait = 70 * time.Millisecond
						return w.seal(a, "")
					}()
			}},
			{"a grant for another process", true, func(w *originalWorld) bool {
				text := w.grantText(a)
				other := bytes.Replace([]byte(text), []byte(fmt.Sprintf(`"pid": %d,`, os.Getpid())), []byte(fmt.Sprintf(`"pid": %d,`, os.Getpid()+1)), 1)
				return a.NotEqual(text, string(other)) && w.seal(a, string(other))
			}},
			{"a grant for another start-up record", true, func(w *originalWorld) bool {
				text := w.grantText(a)
				w.cfg.DRWAInitialProgrammeStartup.RecordDigest = [32]byte{2}
				return w.seal(a, text)
			}},
			{"a grant for another deployment identity", true, func(w *originalWorld) bool {
				text := w.grantText(a)
				w.cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity.SHA256 = "another digest"
				return w.seal(a, text)
			}},
			{"a grant larger than the record allows", true, func(w *originalWorld) bool {
				w.cfg.DRWAInitialProgrammeStartup.ReleaseMaxBytes = 64
				return w.seal(a, w.grantText(a))
			}},
			{"a grant that is not the canonical text", true, func(w *originalWorld) bool {
				return w.seal(a, w.grantText(a)+"\n")
			}},
		} {
			w = world(c.storeMount)
			if w == nil || !c.prepare(w) {
				a.Fail("the arrangement could not be built", c.label)
				return
			}
			if c.label == "a store that is not empty" {
				acquired, err = acquireDRWAOriginal(w.cfg)
				a.ErrorIs(err, drwa.ErrDeploymentIdentity, c.label)
				a.Nil(acquired, c.label)
				a.False(drwaOriginalProcessAcquired.Load(), c.label)
				continue
			}
			w.refused(a, c.label)
		}

		// The same exact arrangement after all of them is still acquired: no
		// refusal above was caused by what an earlier case left behind.
		w = world(true)
		if w == nil || !w.seal(a, w.grantText(a)) {
			return
		}
		acquired, err = acquireDRWAOriginal(w.cfg)
		a.NoError(err)
		a.NotNil(acquired)
		drwaOriginalProcessAcquired.Store(false)

		// A process whose identity cannot be read: refused before any grant is
		// read. /proc is replaced last; nothing after it needs the real one.
		w = world(true)
		if w == nil || !w.seal(a, w.grantText(a)) || !originalTmpfs(a, "/proc") {
			return
		}
		acquired, err = acquireDRWAOriginal(w.cfg)
		a.Error(err)
		a.True(errors.Is(err, os.ErrNotExist), "the read of the process identity failed")
		a.Nil(acquired)
		a.False(drwaOriginalProcessAcquired.Load())
	})
}

func TestQualDRWAOriginalRoleGrantFile(t *testing.T) {
	base := t.TempDir()
	originalNamespace(t, func(a *assert.Assertions) {
		w := newOriginalWorld(a, base, true)
		if w == nil {
			return
		}
		text := w.grantText(a)
		write := func(name, content string) {
			a.NoError(os.WriteFile(filepath.Join(originalReleaseDirectory, name+".json"), []byte(content), 0o600))
		}
		write("exact", text)
		write("empty", "")
		write("not-json", "{")
		write("reordered", `{"role":"validator0"}`+"\n")
		write("duplicate-key", text[:len(text)-3]+`,
  "startup_record_sha256": "0100000000000000000000000000000000000000000000000000000000000000"
}
`)
		write("unknown-key", `{
  "other": 1
}
`)
		write("no-line-feed", text[:len(text)-1])
		a.NoError(os.Mkdir(filepath.Join(originalReleaseDirectory, "directory.json"), 0o700))
		write("linked", text)
		a.NoError(os.Link(filepath.Join(originalReleaseDirectory, "linked.json"), filepath.Join(originalReleaseDirectory, "second.json")))
		a.NoError(os.Link(filepath.Join(originalReleaseDirectory, "linked.json"), filepath.Join(originalReleaseDirectory, "third.json")))
		a.NoError(os.Symlink("exact.json", filepath.Join(originalReleaseDirectory, "symlink.json")))
		_, _, mount := originalIdentifiers(a, originalReleaseDirectory)
		fd, err := unix.Open(originalReleaseDirectory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if !a.NoError(err) {
			return
		}
		defer unix.Close(fd)

		// On a writable release mount even the exact grant is refused.
		_, err = readOriginalRoleGrant(fd, "exact", mount, 4096)
		a.ErrorIs(err, drwa.ErrDeploymentIdentity, "a writable release mount")
		if !originalReadOnly(a, originalReleaseDirectory) {
			return
		}

		grant, err := readOriginalRoleGrant(fd, "exact", mount, 4096)
		a.NoError(err)
		a.Equal(w.store, grant.BackingPath)
		a.Equal("validator0", grant.Role)
		a.Equal(os.Getpid(), grant.Subject.PID)
		a.Equal(mount, grant.ReleaseMount)
		// The size bound is exact.
		_, err = readOriginalRoleGrant(fd, "exact", mount, int64(len(text)))
		a.NoError(err)
		_, err = readOriginalRoleGrant(fd, "exact", mount, int64(len(text))-1)
		a.ErrorIs(err, drwa.ErrDeploymentIdentity, "one byte over the bound")
		_, err = readOriginalRoleGrant(fd, "exact", mount+1, 4096)
		a.ErrorIs(err, drwa.ErrDeploymentIdentity, "a file on another mount than the release mount")

		_, err = readOriginalRoleGrant(fd, "absent", mount, 4096)
		a.ErrorIs(err, unix.ENOENT, "an absent grant is the one case that may be retried")
		_, err = readOriginalRoleGrant(fd, "symlink", mount, 4096)
		a.Error(err)
		a.False(errors.Is(err, unix.ENOENT), "a symbolic link is not followed and is no absent grant")
		for _, name := range []string{"empty", "not-json", "reordered", "duplicate-key", "unknown-key", "no-line-feed", "directory", "linked"} {
			_, err = readOriginalRoleGrant(fd, name, mount, 4096)
			a.ErrorIs(err, drwa.ErrDeploymentIdentity, name)
		}
	})
}

func TestQualDRWAOriginalMountAndProcessIdentity(t *testing.T) {
	base := t.TempDir()
	originalNamespace(t, func(a *assert.Assertions) {
		// A descriptor that is not open, and a directory of another owner.
		_, err := statOriginalMount(-1, true)
		a.ErrorIs(err, unix.EBADF)
		_, err = readOriginalDirectory("/")
		a.ErrorIs(err, drwa.ErrDeploymentIdentity, "the root directory belongs to another user of the host")
		_, err = readOriginalDirectory(filepath.Join(base, "absent"))
		a.ErrorIs(err, unix.ENOENT)
		file := filepath.Join(base, "file")
		a.NoError(os.WriteFile(file, nil, 0o600))
		_, err = readOriginalDirectory(file)
		a.ErrorIs(err, unix.ENOTDIR)
		fd, err := unix.Open(file, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if !a.NoError(err) {
			return
		}
		_, err = statOriginalMount(fd, true)
		a.ErrorIs(err, drwa.ErrDeploymentIdentity, "a file where a directory is required")
		plain, err := statOriginalMount(fd, false)
		a.NoError(err)
		device, inode, mount := originalIdentifiers(a, file)
		a.Equal(originalMount{device: device, inode: inode, mount: mount}, plain)
		a.NoError(unix.Close(fd))

		// The process identity, from the real /proc.
		raw, err := os.ReadFile("/proc/self/stat")
		a.NoError(err)
		ticks, err := strconv.ParseUint(string(bytes.Fields(raw[bytes.LastIndexByte(raw, ')')+1:])[19]), 10, 64)
		a.NoError(err)
		user, err := os.Readlink("/proc/self/ns/user")
		a.NoError(err)
		subject, err := originalSubject()
		a.NoError(err)
		a.Equal(os.Getpid(), subject.PID)
		a.Equal(ticks, subject.StartTicks)
		a.Equal(user, subject.UserNS)
		a.Equal(os.Geteuid(), subject.UID)

		// And from a /proc that does not give one. Each state of the record is
		// refused; none yields an identity.
		if !originalTmpfs(a, "/proc") || !a.NoError(os.MkdirAll("/proc/self/ns", 0o700)) {
			return
		}
		_, err = originalSubject()
		a.ErrorIs(err, os.ErrNotExist, "no process record")
		tail := " S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 "
		for label, record := range map[string]string{
			"no command terminator":  "1 (test" + tail + "77 0 0",
			"too few fields":         "1 (test) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0",
			"start time zero":        "1 (test)" + tail + "0 0 0",
			"start time not numeric": "1 (test)" + tail + "x 0 0",
			"start time negative":    "1 (test)" + tail + "-5 0 0",
		} {
			a.NoError(os.WriteFile("/proc/self/stat", []byte(record), 0o600))
			_, err = originalSubject()
			a.ErrorIs(err, drwa.ErrDeploymentIdentity, label)
		}
		// A command name that itself contains the terminator is read to the
		// last one, and the namespaces must all be readable.
		a.NoError(os.WriteFile("/proc/self/stat", []byte("1 (te) st)"+tail+"77 0 0"), 0o600))
		for _, name := range []string{"pid", "mnt", "user"} {
			_, err = originalSubject()
			a.ErrorIs(err, os.ErrNotExist, "namespace "+name+" not readable")
			a.NoError(os.Symlink(name+":[1]", "/proc/self/ns/"+name))
		}
		_, err = originalSubject()
		a.ErrorIs(err, os.ErrNotExist, "namespace net not readable")
		a.NoError(os.Symlink("net:[1]", "/proc/self/ns/net"))
		subject, err = originalSubject()
		a.NoError(err)
		a.Equal(originalProcessIdentity{GID: os.Getegid(), MountNS: "mnt:[1]", NetNS: "net:[1]", PID: os.Getpid(), PIDNS: "pid:[1]",
			StartTicks: 77, UID: os.Geteuid(), UserNS: "user:[1]"}, subject)
	})
}

// The existing isolated local fixture owns its actual current executing image.
// The runner must preserve the verified release observation and the original
// store acquisition; it does not start any node components in this test.
func TestQualR22OriginalRunnerRetainsExecutingImage(t *testing.T) {
	file, err := os.Open("/proc/self/exe")
	if !assert.NoError(t, err) {
		return
	}
	h := sha256.New()
	n, err := io.Copy(h, file)
	assert.NoError(t, file.Close())
	if !assert.NoError(t, err) {
		return
	}
	pin := config.DRWAStartupReleaseBinary{Bytes: n}
	copy(pin.Digest[:], h.Sum(nil))
	base := t.TempDir()
	originalNamespace(t, func(a *assert.Assertions) {
		defer drwaOriginalProcessAcquired.Store(false)
		w := newOriginalWorld(a, base, true)
		if w == nil || !w.seal(a, w.grantText(a)) {
			return
		}
		startup := w.cfg.DRWAInitialProgrammeStartup
		startup.ReleaseBinary = pin
		startup.SelectedConfiguration = &config.DRWAStartupConfiguration{
			RecordDigest: startup.RecordDigest, MainConfigDigest: [32]byte{2}, RestartConfigDigest: [32]byte{3}, ReleaseBinary: pin,
		}
		w.cfg.FlagsConfig.BootstrapRoundIndex = math.MaxUint64
		runner, err := NewNodeRunner(w.cfg)
		if !a.NoError(err) || !a.NotNil(runner) {
			return
		}
		a.NotNil(runner.drwaOriginal)
		a.False(runner.drwaOriginal.verifyExecutedRelease(startup), "not yet consumed")
		a.NoError(runner.drwaOriginal.consume())
		a.True(runner.drwaOriginal.verifyExecutedRelease(startup))
		entries, err := os.ReadDir(w.store)
		a.NoError(err)
		a.Empty(entries)
	})
}
