package processing

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"golang.org/x/sys/unix"
)

const drwaDirectoryFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

type drwaIdentityDirectory struct {
	fd       int
	admitted unix.Stat_t
}

// The caller supplies the clean absolute identity path. Walk from the root
// descriptor because O_NOFOLLOW applies only to the last component of openat.
func openDRWAIdentityDirectory(path string) (string, *drwaIdentityDirectory, error) {
	return openDRWAIdentityPath(path, true)
}

func openDRWAExistingIdentityDirectory(path string) (string, drwaProvenanceDirectory, error) {
	return openDRWAIdentityPath(path, false)
}

func openDRWAIdentityPath(path string, create bool) (string, *drwaIdentityDirectory, error) {
	fd, err := unix.Open("/", drwaDirectoryFlags, 0)
	if err != nil {
		return "", nil, err
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, openErr := unix.Openat(fd, component, drwaDirectoryFlags, 0)
		if create && errors.Is(openErr, unix.ENOENT) {
			next, openErr = createDRWAIdentityDirectory(fd, component)
		}
		_ = unix.Close(fd)
		if openErr != nil {
			return "", nil, drwaPathRefusal(openErr, drwa.ErrDeploymentIdentity)
		}
		fd = next
	}

	// LevelDB takes a pathname and keeps using it. The kernel's descriptor
	// alias gives LevelDB and the capture reader the same directory even if
	// a component of the original path is renamed after this point.
	alias := drwaDescriptorPath(fd)
	directory := &drwaIdentityDirectory{fd: fd}
	var bound unix.Stat_t
	if err = unix.Fstat(fd, &directory.admitted); err == nil {
		err = unix.Stat(alias, &bound)
	}
	if err == nil && !sameDRWAInode(directory.admitted, bound) {
		err = drwa.ErrDeploymentIdentity
	}
	if err != nil {
		return "", nil, closeDRWAIdentityDirectory(directory, err)
	}
	return alias, directory, nil
}

func createDRWAIdentityDirectory(parent int, component string) (int, error) {
	err := unix.Mkdirat(parent, component, 0700)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return -1, err
	}
	fd, err := unix.Openat(parent, component, drwaDirectoryFlags, 0)
	if err != nil {
		return -1, err
	}
	if err = syncDRWADirectory(parent); err != nil {
		return -1, errors.Join(err, unix.Close(fd))
	}
	return fd, nil
}

func syncDRWADirectory(pathFD int) error {
	fd, err := unix.Openat(pathFD, ".", drwaOutputDirectoryFlags, 0)
	if err != nil {
		return err
	}
	return errors.Join(unix.Fsync(fd), unix.Close(fd))
}

func drwaDescriptorPath(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }

func (d *drwaIdentityDirectory) provenance() drwaProvenanceDirectory { return d }

func (d *drwaIdentityDirectory) close() error { return unix.Close(d.fd) }

func (d *drwaIdentityDirectory) openCapture() (drwaProvenanceCapture, error) {
	var current unix.Stat_t
	if err := unix.Fstat(d.fd, &current); err != nil {
		return nil, err
	}
	if !sameDRWAInode(d.admitted, current) {
		return nil, errDRWAProvenanceTorn
	}
	const name = drwaOriginalGenerationProvenanceKey
	var entry unix.Stat_t
	if err := unix.Fstatat(d.fd, name, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(d.fd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, drwaChangedEntry(err)
	}
	defer unix.Close(fd)

	capture, err := openDRWAProvenanceDescriptor(fd, entry)
	if err != nil {
		return nil, err
	}
	capture.unit = d
	return capture, nil
}

type drwaProvenanceFile struct {
	unit   *drwaIdentityDirectory
	file   *os.File
	opened unix.Stat_t
	raw    []byte
}

func openDRWAProvenanceDescriptor(fd int, expected unix.Stat_t) (*drwaProvenanceFile, error) {
	var opened unix.Stat_t
	if err := unix.Fstat(fd, &opened); err != nil {
		return nil, err
	}
	if opened.Mode&unix.S_IFMT != unix.S_IFREG || opened.Nlink != 1 ||
		!sameDRWAEntry(expected, opened) {
		return nil, errDRWAProvenanceTorn
	}
	// Reopen only the checked inode for I/O. In particular, a FIFO or
	// device found by the O_PATH inspection is never opened for reading.
	file, err := os.Open(drwaDescriptorPath(fd))
	if err != nil {
		return nil, fmt.Errorf("%w opening checked capture: %w", errDRWAProvenanceReadFailed, err)
	}
	var bound unix.Stat_t
	if err = unix.Fstat(int(file.Fd()), &bound); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	if !sameDRWAEntry(opened, bound) {
		return nil, errors.Join(errDRWAProvenanceTorn, file.Close())
	}
	return &drwaProvenanceFile{file: file, opened: opened}, nil
}

func (f *drwaProvenanceFile) close() error {
	if f.unit == nil {
		return nil // The publisher owns the anonymous descriptor.
	}
	return f.file.Close()
}

func (f *drwaProvenanceFile) readBounded(key string, maxBytes int) ([]byte, error) {
	var index int
	switch key {
	case drwaOriginalGenerationProvenanceKey:
	case drwa.DeploymentIdentityRecord:
		index = 1
	case drwaStartupCommitmentKey:
		index = 2
	default:
		return nil, errDRWAProvenanceTorn
	}
	limit := drwaOriginalGenerationMaxBytes()
	if index == 0 {
		limit = min(limit, maxBytes)
	}
	if f.raw == nil {
		info, err := f.file.Stat()
		if err != nil {
			return nil, err
		}
		f.raw, err = readDRWAProvenanceFile(f.file, info, limit)
		if err != nil {
			return nil, err
		}
	}
	if index == 0 {
		if len(f.raw) > limit {
			return nil, errDRWAProvenanceOversize
		}
		return f.raw, nil
	}

	// The canonical V1 record already contains the two companion values.
	// Use its bounded bytes for both comparisons, in their fixed wire order.
	rest := f.raw
	var value []byte
	for i := 0; i <= index; i++ {
		var ok bool
		value, rest, ok = takeDRWAProvenanceField(rest)
		if !ok {
			return nil, errDRWAProvenanceTorn
		}
	}
	if len(value) > maxBytes {
		return nil, errDRWAProvenanceOversize
	}
	return value, nil
}

func (f *drwaProvenanceFile) verifyBinding() error {
	var current unix.Stat_t
	if err := unix.Fstat(int(f.file.Fd()), &current); err != nil {
		return err
	}
	if !sameDRWAEntry(f.opened, current) {
		return errDRWAProvenanceTorn
	}
	if f.unit == nil {
		return nil
	}
	return verifyDRWAEntry(f.unit.fd, drwaOriginalGenerationProvenanceKey, f.opened)
}

func verifyDRWAEntry(fd int, name string, original unix.Stat_t) error {
	var current unix.Stat_t
	if err := unix.Fstatat(fd, name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return drwaChangedEntry(err)
	}
	if !sameDRWAEntry(original, current) {
		return errDRWAProvenanceTorn
	}
	return nil
}

func sameDRWAInode(a, b unix.Stat_t) bool { return a.Dev == b.Dev && a.Ino == b.Ino }

func sameDRWAEntry(a, b unix.Stat_t) bool {
	return sameDRWAInode(a, b) && a.Mode == b.Mode && a.Nlink == b.Nlink &&
		a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

func drwaPathRefusal(err, refusal error) error {
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return errors.Join(refusal, err)
	}
	return err
}

func drwaChangedEntry(err error) error {
	if errors.Is(err, unix.ENOENT) {
		return errors.Join(errDRWAProvenanceTorn, err)
	}
	return drwaPathRefusal(err, errDRWAProvenanceTorn)
}
