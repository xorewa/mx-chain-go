//go:build linux

package processing

import (
	"errors"
	"os"
	"strconv"
	"strings"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"golang.org/x/sys/unix"
)

const drwaOutputDirectoryFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

type drwaOutputInode struct {
	dev uint64
	ino uint64
}

type drwaOriginalOutputRoot struct {
	path      string
	ancestors []drwaOutputInode
	identity  *drwaIdentityDirectory
}

func pinDRWAOriginalOutput(path string, directory drwaProvenanceDirectory) (*drwaOriginalOutputRoot, error) {
	identity, ok := directory.(*drwaIdentityDirectory)
	if !ok {
		return nil, errDRWAProvenanceMissing
	}
	ancestors, err := walkDRWAOriginalOutputPath(path)
	if err != nil {
		return nil, err
	}
	last := ancestors[len(ancestors)-1]
	if last.dev != uint64(identity.admitted.Dev) || last.ino != uint64(identity.admitted.Ino) {
		return nil, errDRWAProvenanceMismatch
	}
	return &drwaOriginalOutputRoot{path: path, ancestors: ancestors, identity: identity}, nil
}

func walkDRWAOriginalOutputPath(path string) ([]drwaOutputInode, error) {
	fd, err := unix.Open("/", drwaDirectoryFlags, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	var ancestors []drwaOutputInode
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, openErr := unix.Openat(fd, part, drwaDirectoryFlags, 0)
		if openErr != nil {
			return nil, openErr
		}
		_ = unix.Close(fd)
		fd = next
		var info unix.Stat_t
		if err = unix.Fstat(fd, &info); err != nil {
			return nil, err
		}
		ancestors = append(ancestors, drwaOutputInode{dev: uint64(info.Dev), ino: uint64(info.Ino)})
	}
	return ancestors, nil
}

func (root *drwaOriginalOutputRoot) checkPath() error {
	ancestors, err := walkDRWAOriginalOutputPath(root.path)
	if err != nil {
		return err
	}
	for i, expected := range root.ancestors {
		if ancestors[i] != expected {
			return errDRWAProvenanceMismatch
		}
	}
	return nil
}

type drwaStagedOriginalOutput struct {
	file   *os.File
	staged unix.Stat_t
}

func (d drwaStagedOriginalOutput) openCapture() (drwaProvenanceCapture, error) {
	var opened unix.Stat_t
	if err := unix.Fstat(int(d.file.Fd()), &opened); err != nil {
		return nil, err
	}
	if opened.Mode&unix.S_IFMT != unix.S_IFREG || opened.Nlink != 0 || !sameDRWAEntry(d.staged, opened) {
		return nil, errDRWAProvenanceTorn
	}
	return &drwaProvenanceFile{file: d.file, opened: opened}, nil
}

func (check drwaOutputCheckpoint) after(step string, err error) error {
	if err != nil || check == nil {
		return err
	}
	return check(step)
}

func (root *drwaOriginalOutputRoot) publish(raw []byte, verify func(drwaProvenanceCaptureOpener) error,
	checkpoint drwaOutputCheckpoint) error {
	if err := root.checkPath(); err != nil {
		return err
	}
	parent, err := unix.Openat(root.identity.fd, ".", drwaOutputDirectoryFlags, 0)
	if err != nil {
		return err
	}
	parentDir := os.NewFile(uintptr(parent), "original output identity directory")
	defer parentDir.Close()
	// The publisher and interrupted-output cleanup hold the same inode lock.
	if err = unix.Flock(parent, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	const target = drwaOriginalGenerationProvenanceKey
	var existing unix.Stat_t
	err = unix.Fstatat(parent, target, &existing, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		return os.ErrExist
	}
	if !errors.Is(err, unix.ENOENT) {
		return err
	}

	fd, err := unix.Openat(parent, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0400)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "anonymous original output")
	defer file.Close()
	if err = checkpoint.after("stage created", nil); err != nil {
		return err
	}
	_, err = file.Write(raw)
	if err = checkpoint.after("stage written", err); err != nil {
		return err
	}
	if err = checkpoint.after("stage synced", file.Sync()); err != nil {
		return err
	}
	var staged unix.Stat_t
	if err = unix.Fstat(fd, &staged); err != nil {
		return err
	}
	if err = verify(drwaStagedOriginalOutput{file: file, staged: staged}); err != nil {
		return err
	}
	if err = checkpoint.after("stage verified", nil); err != nil {
		return err
	}
	if err = checkpoint.after("before placement", nil); err != nil {
		return err
	}
	if err = root.checkPath(); err != nil {
		return err
	}
	var current unix.Stat_t
	if err = unix.Fstat(fd, &current); err != nil {
		return err
	}
	if !sameDRWAEntry(staged, current) {
		return errDRWAProvenanceTorn
	}
	if err = linkDRWAOriginalOutput(fd, parent, target, staged); err != nil {
		return err
	}

	// Once linked, the complete, verified file is the write-once output.
	// A late error must not unlink a name that could now belong to another
	// inode. The caller still fails startup on any late or durability error.
	if err = checkpoint.after("set linked", nil); err != nil {
		return err
	}
	if err = checkpoint.after("identity directory synced", parentDir.Sync()); err != nil {
		return err
	}
	if err = checkDRWAPublishedOutput(fd, parent, target, staged); err != nil {
		return err
	}
	if err = verify(root.identity); err != nil {
		return err
	}
	if err = checkpoint.after("set verified", nil); err != nil {
		return err
	}
	if err = checkDRWAPublishedOutput(fd, parent, target, staged); err != nil {
		return err
	}
	return root.checkPath()
}

func linkDRWAOriginalOutput(fd, parent int, target string, staged unix.Stat_t) error {
	err := unix.Linkat(fd, "", parent, target, unix.AT_EMPTY_PATH)
	if !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.EPERM) {
		return err
	}
	// An unprivileged caller can link an O_TMPFILE via its own procfs
	// descriptor entry. No caller-provided name can select the source.
	proc, err := unix.Open("/proc/self/fd", drwaOutputDirectoryFlags, 0)
	if err != nil {
		return err
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	if err = unix.Fstatfs(proc, &fs); err != nil {
		return err
	}
	if fs.Type != unix.PROC_SUPER_MAGIC {
		return errDRWAProvenanceTorn
	}
	source := strconv.Itoa(fd)
	var alias unix.Stat_t
	if err = unix.Fstatat(proc, source, &alias, 0); err != nil {
		return err
	}
	if !sameDRWAEntry(staged, alias) {
		return errDRWAProvenanceTorn
	}
	return unix.Linkat(proc, source, parent, target, unix.AT_SYMLINK_FOLLOW)
}

func checkDRWAPublishedOutput(fd, parent int, target string, staged unix.Stat_t) error {
	var linked unix.Stat_t
	if err := unix.Fstat(fd, &linked); err != nil {
		return err
	}
	// Linking changes ctime and link count. The same inode and data
	// metadata must agree with the stage verified before linking.
	if !sameDRWAInode(staged, linked) || linked.Nlink != 1 || linked.Mode != staged.Mode ||
		linked.Size != staged.Size || linked.Mtim != staged.Mtim {
		return errDRWAProvenanceTorn
	}
	return verifyDRWAEntry(parent, target, linked)
}

// The fresh retry remains refused. Authenticate retained records under the
// native read lock and check that no output publisher holds the directory lock.
func cleanInterruptedDRWAOutput(path string, identity, commitment []byte) (err error) {
	if len(commitment) == 0 {
		return drwa.ErrDeploymentIdentity
	}
	path, err = drwaIdentityPath(path)
	if err != nil {
		return err
	}
	alias, directory, err := openDRWAIdentityPath(path, false)
	if err != nil {
		return err
	}
	defer func() { err = closeDRWAIdentityDirectory(directory, err) }()
	// Refuse missing or redirected native locks without letting LevelDB
	// create one. Capture and cleanup also lock the identity directory inode.
	var lock unix.Stat_t
	if err = unix.Fstatat(directory.fd, "LOCK", &lock, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if lock.Mode&unix.S_IFMT != unix.S_IFREG || lock.Nlink != 1 {
		return drwa.ErrDeploymentIdentity
	}
	db, err := leveldb.OpenFile(alias, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	if err = verifyDRWARetainedIdentityRecords(db, identity, commitment); err != nil {
		return err
	}
	return checkDRWAOutputDirectoryLock(directory)
}

// The current publisher stages in an anonymous inode. Preserve any legacy
// named residue. Linux unlinkat resolves a name again even under a pinned
// parent, and an advisory lock cannot exclude another namespace writer.
func checkDRWAOutputDirectoryLock(directory *drwaIdentityDirectory) error {
	fd, err := unix.Openat(directory.fd, ".", drwaOutputDirectoryFlags, 0)
	if err != nil {
		return err
	}
	return errors.Join(unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB), unix.Close(fd))
}
