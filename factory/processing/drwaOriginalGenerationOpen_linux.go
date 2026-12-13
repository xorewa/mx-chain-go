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
func openDRWAIdentityDirectory(path string) (string, drwaProvenanceDirectory, error) {
	fd, err := unix.Open("/", drwaDirectoryFlags, 0)
	if err != nil {
		return "", nil, err
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, openErr := unix.Openat(fd, component, drwaDirectoryFlags, 0)
		if errors.Is(openErr, unix.ENOENT) {
			openErr = unix.Mkdirat(fd, component, 0700)
			if openErr == nil || errors.Is(openErr, unix.EEXIST) {
				next, openErr = unix.Openat(fd, component, drwaDirectoryFlags, 0)
			}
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

func drwaDescriptorPath(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }

func (d *drwaIdentityDirectory) close() error { return unix.Close(d.fd) }

func (d *drwaIdentityDirectory) openCapture() (drwaProvenanceCapture, error) {
	var current unix.Stat_t
	if err := unix.Fstat(d.fd, &current); err != nil {
		return nil, err
	}
	if !sameDRWAInode(d.admitted, current) {
		return nil, errDRWAProvenanceTorn
	}
	fd, err := unix.Openat(d.fd, drwaOriginalGenerationProvenanceKey, drwaDirectoryFlags, 0)
	if err != nil {
		return nil, drwaPathRefusal(err, errDRWAProvenanceTorn)
	}
	capture := &drwaProvenanceFiles{unit: d, fd: fd, members: make(map[string]unix.Stat_t, 3)}
	if err = unix.Fstat(fd, &capture.opened); err != nil {
		return nil, errors.Join(err, capture.close())
	}
	return capture, nil
}

type drwaProvenanceFiles struct {
	unit    *drwaIdentityDirectory
	fd      int
	opened  unix.Stat_t
	members map[string]unix.Stat_t
}

func (f *drwaProvenanceFiles) close() error { return unix.Close(f.fd) }

func (f *drwaProvenanceFiles) readBounded(key string, maxBytes int) ([]byte, error) {
	// Only these three fixed names can reach an openat call.
	switch key {
	case drwaOriginalGenerationProvenanceKey, drwa.DeploymentIdentityRecord, drwaStartupCommitmentKey:
	default:
		return nil, errDRWAProvenanceTorn
	}
	var entry unix.Stat_t
	if err := unix.Fstatat(f.fd, key, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	return f.readMember(key, maxBytes, entry)
}

func (f *drwaProvenanceFiles) readMember(key string, maxBytes int, entry unix.Stat_t) ([]byte, error) {
	if entry.Mode&unix.S_IFMT != unix.S_IFREG || entry.Nlink != 1 {
		return nil, errDRWAProvenanceTorn
	}
	// O_PATH inspects a replacement without opening a device or FIFO for I/O.
	fd, err := unix.Openat(f.fd, key, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, drwaChangedEntry(err)
	}
	defer unix.Close(fd)
	var opened unix.Stat_t
	if err = unix.Fstat(fd, &opened); err != nil {
		return nil, err
	}
	if !sameDRWAEntry(entry, opened) {
		return nil, errDRWAProvenanceTorn
	}
	if opened.Size > int64(maxBytes) {
		return nil, errDRWAProvenanceOversize
	}

	// Open the checked regular inode for I/O through its still-live descriptor.
	// This alias resolves only in procfs, without consulting the capture name.
	file, err := os.Open(drwaDescriptorPath(fd))
	if err != nil {
		return nil, fmt.Errorf("%w opening checked member %s: %w", errDRWAProvenanceReadFailed, key, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	raw, err := readDRWAProvenanceFile(file, info, maxBytes)
	if err != nil {
		return nil, err
	}
	f.members[key] = opened
	return raw, nil
}

func (f *drwaProvenanceFiles) verifyBinding() error {
	for key, member := range f.members {
		if err := verifyDRWAEntry(f.fd, key, member); err != nil {
			return err
		}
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
