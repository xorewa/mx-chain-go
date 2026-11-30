package node

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

// DEFECTS 59 (a lead): statOriginalMount accepts a memfd whose mount id reads
// 0 with the STATX_MNT_ID bit set (measured in
// TestQualCICovStatOriginalMountOverEveryDescriptorKind). The question: does
// that let a node take an ORIGINAL startup - owner ruling SP2-59 (OWNER_RULINGS.md
// L5, L13, 26 Nov): "The approved identity source is the sealed start-up record
// and deployment identity of the package the node was started from"; "a fresh
// genesis is an explicit no-predecessor case. The identity comes from the sealed
// start-up record" - from a source that is not the package's read-only release
// mount? Through the startup path (acquireDRWAOriginal), in the private mount
// namespace world of qual_drwa_original_acquire_linux_test.go (reused, not
// edited): a memfd holding the EXACT valid grant text is presented as the
// role's grant in every way a process can name it in the release directory.
// Each is refused; the control - the same grant as the host publishes it - is
// acquired.
func TestQualCICovOriginalStartupFromAMemfdGrantIsRefused(t *testing.T) {
	base := t.TempDir()
	originalNamespace(t, func(a *assert.Assertions) {
		defer drwaOriginalProcessAcquired.Store(false)
		next := 0
		world := func() *originalWorld {
			next++
			return newOriginalWorld(a, filepath.Join(base, strconv.Itoa(next)), true)
		}
		memfdWith := func(text string) int {
			fd, err := unix.MemfdCreate("forged-grant", 0)
			if !a.NoError(err) {
				return -1
			}
			_, err = unix.Write(fd, []byte(text))
			a.NoError(err)
			return fd
		}
		grant := filepath.Join(originalReleaseDirectory, "validator0.json")

		// 1. The grant as a symbolic link to the memfd's descriptor.
		w := world()
		if w == nil {
			return
		}
		fd := memfdWith(w.grantText(a))
		a.NoError(os.Symlink(fmt.Sprintf("/proc/self/fd/%d", fd), grant))
		if !w.seal(a, "") {
			return
		}
		w.refused(a, "a grant that is a link to a memfd's descriptor (O_NOFOLLOW)")
		_ = unix.Close(fd)
		a.NoError(unix.Unmount(originalReleaseDirectory, unix.MNT_DETACH))
		a.NoError(unix.Unmount("/opt", unix.MNT_DETACH))

		// 2. The memfd linked into the release directory as the grant: the
		// kernel does not place it there (measured), so the grant is absent
		// and the acquisition refuses at its deadline.
		w = world()
		if w == nil {
			return
		}
		fd = memfdWith(w.grantText(a))
		dir, err := unix.Open(originalReleaseDirectory, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		a.NoError(err)
		linkErr := unix.Linkat(fd, "", dir, "validator0.json", unix.AT_EMPTY_PATH)
		t.Logf("DEFECTS 59: linkat(memfd, AT_EMPTY_PATH) into the release directory: %v", linkErr)
		a.Error(linkErr, "a memfd cannot be linked into the release mount")
		procLinkErr := unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd), dir, "validator0.json", unix.AT_SYMLINK_FOLLOW)
		t.Logf("DEFECTS 59: linkat(/proc/self/fd/N, AT_SYMLINK_FOLLOW) into the release directory: %v", procLinkErr)
		a.Error(procLinkErr, "nor through its proc link")
		_ = unix.Close(dir)
		if !w.seal(a, "") {
			return
		}
		w.cfg.DRWAInitialProgrammeStartup.ReleaseWait = 100 * 1e6 // 100 ms: the grant never appears
		w.refused(a, "no grant in the release directory")
		_ = unix.Close(fd)
		a.NoError(unix.Unmount(originalReleaseDirectory, unix.MNT_DETACH))
		a.NoError(unix.Unmount("/opt", unix.MNT_DETACH))

		// The control: the same grant text, published by the host as a file
		// of the release mount, is acquired.
		w = world()
		if w == nil || !w.seal(a, w.grantText(a)) {
			return
		}
		acquired, err := acquireDRWAOriginal(w.cfg)
		a.NoError(err, "the control")
		a.NotNil(acquired)
	})
}
