//go:build linux

package drwa

// SYNTHETIC sealed-environment harness for the SP2-81C registration
// acknowledgement coverage tests. Every release tree, manifest, record,
// digest, grant, process image and REST response built here is a synthetic
// test fixture. It exists only inside a private user+mount namespace whose
// /opt and /tmp are fresh tmpfs mounts. Before any mount the child proves,
// from kernel state it reads itself (see regackNSContained), that its user and
// mount namespaces are not its parent's; otherwise it fails.
// One host path is written by design: when the test runs with coverage, the
// child adds its covmeta/covcounters files to this test binary's own Go
// coverage directory (-test.gocoverdir), re-bound into the namespace so the
// parent's teardown merges them. The parent asserts after every child that
// those are the only additions there and that host /opt's direct entries and
// the fixed sealed paths are unchanged in the bounded sense stated at
// regackNSHostState. No real release, key, operator file or network endpoint
// is used.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	regackNSChildEnv    = "DRWA_QUAL_REGACK_NS_CHILD"
	regackNSParentEnv   = "DRWA_QUAL_REGACK_NS_PARENT"
	regackNSClientEnv   = "DRWA_QUAL_REGACK_NS_CLIENT"
	regackNSRequiredEnv = "DRWA_REGACK_NS_REQUIRED"
	regackNSResult      = "DRWA-REGACK-NS-RESULT "
	regackNSUnavailable = "DRWA-REGACK-NS-UNAVAILABLE "

	// Synthetic tree locations, all inside the namespace's private /opt tmpfs.
	regackNSRoot    = "/opt/drwa-synthetic"
	regackNSPackage = regackNSRoot + "/package"
	regackNSStage   = "/opt/drwa-release-stage"
	regackNSNode    = regackNSRoot + "/runner/node"
	regackNSScript  = regackNSRoot + "/runner-source/scripts/drwa-localnet-admin-ack-only.mjs"
	regackNSOther   = regackNSRoot + "/other-image"
	regackNSCommand = "runner-source/scripts/drwa-localnet-admin-ack-only.mjs"
	regackNSStartup = "node/config/drwa-startup-record.json"
	regackNSIdent   = "node/config/deployment-identity.bin"
)

// The client role is a re-execution of this test binary whose argv is
// exactly the sealed runner's [node, script]. It never runs a test.
func init() {
	if os.Getenv(regackNSClientEnv) == "1" {
		os.Exit(regackNSClientMain(os.Stdin, os.Stdout))
	}
}

func regackNSSum(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func regackNSErr(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrRegistrationAckUnavailable):
		return "unavailable"
	default:
		return "other: " + err.Error()
	}
}

// regackNSInChild reports whether this process is the namespace child of t.
func regackNSInChild(t *testing.T) bool {
	return os.Getenv(regackNSChildEnv) == t.Name()
}

func regackNSEnviron() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, regackNSChildEnv+"=") || strings.HasPrefix(kv, regackNSClientEnv+"=") ||
			strings.HasPrefix(kv, regackNSParentEnv+"=") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

func regackNSNotAvailable(t *testing.T, reason string) {
	t.Helper()
	if os.Getenv(regackNSRequiredEnv) != "" {
		t.Fatalf("%s is set but the private user+mount namespace is unavailable: %s", regackNSRequiredEnv, reason)
	}
	t.Skipf("private user+mount namespace unavailable (%s); set %s to require it", reason, regackNSRequiredEnv)
}

func regackNSCoverDir() string {
	if f := flag.Lookup("test.gocoverdir"); f != nil {
		return f.Value.String()
	}
	return ""
}

// regackNSParent identifies the spawning process and the namespaces the
// child must have left.
type regackNSParent struct {
	PID, UID, GID   int
	UserNS, MountNS string
}

func regackNSSelfParent(t *testing.T) regackNSParent {
	t.Helper()
	mnt, _, _, user := regackNSNamespaces(t)
	return regackNSParent{PID: os.Getpid(), UID: os.Getuid(), GID: os.Getgid(), UserNS: user, MountNS: mnt}
}

// regackNSKernelParentPID names the process whose identities the child reads
// from the kernel. It is os.Getppid; it is a variable only so a test-only
// probe can feed a wrong parent identity.
var regackNSKernelParentPID = os.Getppid

// regackNSContained fails the child unless it is the direct child of the
// recorded parent, in a different user and mount namespace, with exactly the
// one-identity maps the parent installed. It runs before any mount.
//
// The environment record (PID, namespace links, UID, GID) is cross-checked
// but is not relied on. Independently, the child reads its parent's
// identities from the kernel (P = getppid) and requires all of:
//   - mount namespace: no mount ID in /proc/P/mountinfo appears in
//     /proc/self/mountinfo. The kernel gives every mount of a new mount
//     namespace a new ID; a shared mount namespace lists the same IDs.
//   - user namespace, by kernel object identity: the parent passes an open
//     descriptor of its own user namespace (regackNSParentUserNSFD). The
//     kernel must report it as a user namespace (NS_GET_NSTYPE), it must name
//     the namespace in the parent record, and its device and inode must differ
//     from those of /proc/self/ns/user. This holds alike at top level and
//     when the parent itself runs inside a root-mapped user namespace (the CI
//     coverage step), where the parent's and the child's uid_map/gid_map
//     render identically ("0 0 1") and so cannot tell the two apart.
//   - direct child: the parent opens /proc/<child>/ns/user and requires that
//     NS_GET_PARENT on it returns its own user namespace (same device and
//     inode), then sends its verdict on regackNSVerdictFD; the child requires
//     the verdict "1" before it continues. The kernel answers NS_GET_PARENT
//     only for an owner inside the caller's namespace scope, so the child
//     cannot ask it about its own namespace; the parent can.
//   - privilege: the kernel refuses this child readlink and stat of
//     /proc/P/ns/mnt and /proc/P/ns/user (ptrace-read gated), so the child
//     holds no ptrace-read right over its parent.
//   - identity maps: /proc/self/uid_map and gid_map are each exactly one
//     extent "0 <outer> 1", and the parent's real, effective, saved and
//     filesystem UIDs and GIDs in /proc/P/status all read as 0 here, so they
//     are exactly the one outer identity the child's maps install.
//
// Not proven: the parent's numeric UID/GID in its own namespace (only the
// environment record states it, and it is checked against the maps).
func regackNSContained(t *testing.T) {
	t.Helper()
	var parent regackNSParent
	raw := os.Getenv(regackNSParentEnv)
	if raw == "" || json.Unmarshal([]byte(raw), &parent) != nil {
		t.Fatalf("containment: no parent namespace record; refusing to mount")
	}
	mnt, _, _, user := regackNSNamespaces(t)
	read := func(path string) string {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("containment: %s: %v; refusing to mount", path, err)
		}
		return strings.Join(strings.Fields(string(content)), " ")
	}
	readLines := func(path string) []string {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("containment: %s: %v; refusing to mount", path, err)
		}
		return strings.Split(strings.TrimRight(string(content), "\n"), "\n")
	}
	kernelParent := fmt.Sprintf("/proc/%d/", regackNSKernelParentPID())
	ownUIDMap, ownGIDMap := read("/proc/self/uid_map"), read("/proc/self/gid_map")
	parentUserNS := regackNSInheritedUserNS(parent.UserNS)
	verdict := regackNSReadVerdict()
	checks := []struct {
		name string
		ok   bool
	}{
		{"parent pid", os.Getppid() == parent.PID},
		{"fresh user namespace", parent.UserNS != "" && user != parent.UserNS},
		{"fresh mount namespace", parent.MountNS != "" && mnt != parent.MountNS},
		{"uid map", ownUIDMap == fmt.Sprintf("0 %d 1", parent.UID)},
		{"gid map", ownGIDMap == fmt.Sprintf("0 %d 1", parent.GID)},
		{"setgroups", read("/proc/self/setgroups") == "deny"},
		{"kernel: parent mount namespace differs (mountinfo IDs disjoint)",
			regackNSMountIDsDisjoint(readLines("/proc/self/mountinfo"), readLines(kernelParent+"mountinfo"))},
		{"kernel: inherited parent user namespace descriptor is a user namespace", parentUserNS.isUserNS},
		{"kernel: inherited parent user namespace descriptor matches the parent record", parentUserNS.matchesRecord},
		{"kernel: own user namespace is not the parent's (device and inode differ)", parentUserNS.differsFromOwn},
		{"kernel: parent confirms NS_GET_PARENT of this user namespace is its own", verdict == "1"},
		{"kernel: parent ns/mnt refused", regackNSRefused(kernelParent + "ns/mnt")},
		{"kernel: parent ns/user refused", regackNSRefused(kernelParent + "ns/user")},
		{"kernel: single uid map", regackNSSingleMap(ownUIDMap)},
		{"kernel: single gid map", regackNSSingleMap(ownGIDMap)},
		{"kernel: parent uids are the mapped identity", regackNSStatusMapped(readLines(kernelParent+"status"), "Uid:")},
		{"kernel: parent gids are the mapped identity", regackNSStatusMapped(readLines(kernelParent+"status"), "Gid:")},
	}
	var failed []string
	for _, check := range checks {
		if !check.ok {
			failed = append(failed, check.name)
		}
	}
	if len(failed) > 0 {
		t.Fatalf("containment: %s check failed; refusing to mount", strings.Join(failed, "; "))
	}
}

// regackNSParentUserNSFD and regackNSVerdictFD are the descriptors
// regackNSSpawn passes to the child (ExtraFiles 0 and 1).
const (
	regackNSParentUserNSFD = 3
	regackNSVerdictFD      = 4
)

type regackNSInherited struct {
	isUserNS, matchesRecord, differsFromOwn bool
}

// regackNSInheritedUserNS compares, by kernel object identity, the parent's
// user namespace descriptor with this process's own user namespace, then
// closes the descriptor so no later process inherits it.
func regackNSInheritedUserNS(record string) regackNSInherited {
	var out regackNSInherited
	defer func() { _ = unix.Close(regackNSParentUserNSFD) }()
	nsType, err := unix.IoctlRetInt(regackNSParentUserNSFD, unix.NS_GET_NSTYPE)
	if err != nil {
		return out
	}
	out.isUserNS = nsType == unix.CLONE_NEWUSER
	var inherited, own unix.Stat_t
	if unix.Fstat(regackNSParentUserNSFD, &inherited) != nil || unix.Stat("/proc/self/ns/user", &own) != nil {
		return out
	}
	out.matchesRecord = record == fmt.Sprintf("user:[%d]", inherited.Ino)
	out.differsFromOwn = inherited.Dev != own.Dev || inherited.Ino != own.Ino
	return out
}

// regackNSReadVerdict reads the parent's NS_GET_PARENT verdict (everything
// until the parent closes its end) and closes the descriptor.
func regackNSReadVerdict() string {
	verdict := os.NewFile(regackNSVerdictFD, "regack-ns-verdict")
	if verdict == nil {
		return ""
	}
	defer func() { _ = verdict.Close() }()
	raw, err := io.ReadAll(verdict)
	if err != nil {
		return ""
	}
	return string(raw)
}

// regackNSChildOfOwnUserNS reports whether the kernel names this process's
// own user namespace as the parent (NS_GET_PARENT) of the user namespace of
// process pid, and that the two namespaces differ.
func regackNSChildOfOwnUserNS(pid int, own *os.File) (bool, string) {
	child, err := os.Open(fmt.Sprintf("/proc/%d/ns/user", pid))
	if err != nil {
		return false, err.Error()
	}
	defer func() { _ = child.Close() }()
	parentFD, err := unix.IoctlRetInt(int(child.Fd()), unix.NS_GET_PARENT)
	if err != nil {
		return false, "NS_GET_PARENT: " + err.Error()
	}
	defer func() { _ = unix.Close(parentFD) }()
	var reported, mine, childNS unix.Stat_t
	if err = unix.Fstat(parentFD, &reported); err != nil {
		return false, err.Error()
	}
	if err = unix.Fstat(int(own.Fd()), &mine); err != nil {
		return false, err.Error()
	}
	if err = unix.Fstat(int(child.Fd()), &childNS); err != nil {
		return false, err.Error()
	}
	if reported.Dev != mine.Dev || reported.Ino != mine.Ino {
		return false, fmt.Sprintf("parent of child user namespace is %d:%d, own is %d:%d", reported.Dev, reported.Ino, mine.Dev, mine.Ino)
	}
	if childNS.Dev == mine.Dev && childNS.Ino == mine.Ino {
		return false, "child shares this user namespace"
	}
	return true, ""
}

// regackNSMountIDsDisjoint reports whether two mountinfo listings are both
// non-empty and share no mount ID (the first field of each line).
func regackNSMountIDsDisjoint(own, other []string) bool {
	ids := func(lines []string) map[string]bool {
		set := map[string]bool{}
		for _, line := range lines {
			if fields := strings.Fields(line); len(fields) > 0 {
				set[fields[0]] = true
			}
		}
		return set
	}
	a, b := ids(own), ids(other)
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for id := range a {
		if b[id] {
			return false
		}
	}
	return true
}

// regackNSRefused reports whether the kernel refuses both readlink and stat
// of path with a permission error.
func regackNSRefused(path string) bool {
	_, linkErr := os.Readlink(path)
	_, statErr := os.Stat(path)
	return errors.Is(linkErr, os.ErrPermission) && errors.Is(statErr, os.ErrPermission)
}

// regackNSSingleMap reports whether a whitespace-joined id map is exactly one
// extent mapping inside id 0 to one mapped outer id with count 1.
func regackNSSingleMap(idMap string) bool {
	fields := strings.Fields(idMap)
	if len(fields) != 3 || fields[0] != "0" || fields[2] != "1" {
		return false
	}
	outer, err := strconv.ParseUint(fields[1], 10, 32)
	return err == nil && outer != 4294967295
}

// regackNSStatusMapped reports whether /proc status lines hold exactly one
// line with label whose four ids (real, effective, saved, filesystem) all read
// as 0 in this namespace.
func regackNSStatusMapped(lines []string, label string) bool {
	found := 0
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != label {
			continue
		}
		found++
		if len(fields) != 5 {
			return false
		}
		for _, id := range fields[1:] {
			if id != "0" {
				return false
			}
		}
	}
	return found == 1
}

// regackNSHostOptDir is the host directory whose direct entries are
// recorded. It is "/opt"; it is a variable only so a test-only probe can feed
// a failing directory read.
var regackNSHostOptDir = "/opt"

// regackNSHostState records host state a child could affect: the fixed sealed
// paths, the direct entries of host /opt and the coverage directory listing.
//
// What the before/after comparison proves, for each fixed path and each
// direct entry of host /opt: existence, file type and permission bits, size,
// modification time, device and inode are unchanged; for a regular file the
// SHA-256 of its content is unchanged; for a symlink its target is unchanged.
// The coverage directory loses no entry and gains only Go coverage file names.
// Any read error (Lstat other than not-exist, ReadDir, opening or reading a
// regular file for hashing) fails the test; nothing is silently skipped.
//
// What it does not prove: anything below the first level of /opt (a
// directory's own modification time changes only when its direct entries are
// added, removed or renamed); any other host path, including other /tmp
// entries, /tmp itself and the content of the coverage files; a change undone
// before the second snapshot, including a restored modification time; and
// which process made a change (other host processes are not excluded).
type regackNSHostState struct {
	Paths map[string]string
	Opt   map[string]string
	Cover map[string]bool
}

func regackNSDescribe(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "absent"
		}
		t.Fatalf("host integrity: lstat %s: %v", path, err)
	}
	desc := fmt.Sprintf("%s %d %d", info.Mode(), info.Size(), info.ModTime().UnixNano())
	if sys, ok := info.Sys().(*syscall.Stat_t); ok {
		desc += fmt.Sprintf(" dev=%d ino=%d", sys.Dev, sys.Ino)
	} else {
		t.Fatalf("host integrity: lstat %s: no device and inode", path)
	}
	switch {
	case info.Mode().IsRegular():
		file, err := os.Open(path)
		if err != nil {
			t.Fatalf("host integrity: open %s for SHA-256: %v", path, err)
		}
		hash := sha256.New()
		_, err = io.Copy(hash, file)
		_ = file.Close()
		if err != nil {
			t.Fatalf("host integrity: read %s for SHA-256: %v", path, err)
		}
		desc += " sha256=" + hex.EncodeToString(hash.Sum(nil))
	case info.Mode()&os.ModeSymlink != 0:
		target, err := os.Readlink(path)
		if err != nil {
			t.Fatalf("host integrity: readlink %s: %v", path, err)
		}
		desc += " target=" + target
	}
	return desc
}

func regackNSHost(t *testing.T) regackNSHostState {
	t.Helper()
	state := regackNSHostState{Paths: map[string]string{}, Opt: map[string]string{}, Cover: map[string]bool{}}
	for _, path := range []string{registrationSourceRelease, registrationPrivateSocket, regackNSRoot, regackNSStage, "/tmp/synthetic-peer.sock", "/opt", "/tmp"} {
		state.Paths[path] = regackNSDescribe(t, path)
	}
	entries, err := os.ReadDir(regackNSHostOptDir)
	if err != nil {
		t.Fatalf("host integrity: cannot list host %s to record its direct entries: %v", regackNSHostOptDir, err)
	}
	for _, entry := range entries {
		state.Opt[entry.Name()] = regackNSDescribe(t, filepath.Join(regackNSHostOptDir, entry.Name()))
	}
	if dir := regackNSCoverDir(); dir != "" {
		entries, err = os.ReadDir(dir)
		require.NoError(t, err)
		for _, entry := range entries {
			state.Cover[entry.Name()] = true
		}
	}
	return state
}

var regackNSCoverFile = regexp.MustCompile(`^cov(meta|counters)\.[0-9a-f]+(\.[0-9]+\.[0-9]+)?$`)

// regackNSHostUnchanged asserts that, within the bounds stated at
// regackNSHostState, the only host change is new coverage files.
func regackNSHostUnchanged(t *testing.T, before regackNSHostState) {
	t.Helper()
	after := regackNSHost(t)
	paths := map[string]string{}
	for path, state := range before.Paths {
		if path != "/tmp" {
			paths[path] = state
		}
	}
	afterPaths := map[string]string{}
	for path, state := range after.Paths {
		if path != "/tmp" {
			afterPaths[path] = state
		}
	}
	// /tmp is shared with other host processes; only its fixed entries above
	// are compared, never its own modification time.
	require.Equal(t, paths, afterPaths, "fixed host path changed (type, mode, size, mtime, device, inode, regular-file SHA-256 or symlink target)")
	require.Equal(t, before.Opt, after.Opt, "direct entry of host /opt changed (type, mode, size, mtime, device, inode, regular-file SHA-256 or symlink target)")
	for name := range before.Cover {
		require.True(t, after.Cover[name], "coverage file removed: %s", name)
	}
	for name := range after.Cover {
		if !before.Cover[name] {
			require.Regexp(t, regackNSCoverFile, name, "unexpected host write in the coverage directory")
		}
	}
}

// regackNSSpawn re-executes t alone inside a new user+mount namespace and
// decodes the child's single result line into out.
func regackNSSpawn(t *testing.T, argv0 string, out any) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	if argv0 == "" {
		argv0 = exe
	}
	args := []string{argv0, "-test.run=^" + regexp.QuoteMeta(t.Name()) + "$", "-test.timeout=10m"}
	if dir := regackNSCoverDir(); dir != "" {
		// The child's counters land in this test's own coverage directory
		// and are merged by the parent's normal coverage teardown.
		args = append(args, "-test.gocoverdir="+dir)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 11*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe)
	cmd.Args = args
	parent, err := json.Marshal(regackNSSelfParent(t))
	require.NoError(t, err)
	cmd.Env = append(regackNSEnviron(), regackNSChildEnv+"="+t.Name(), regackNSParentEnv+"="+string(parent))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// The child's user namespace identity witnesses (see regackNSContained):
	// this process's own user namespace and a pipe for the NS_GET_PARENT
	// verdict, as the child's descriptors 3 and 4.
	ownUserNS, err := os.Open("/proc/self/ns/user")
	require.NoError(t, err)
	defer func() { _ = ownUserNS.Close() }()
	verdictRead, verdictWrite, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _ = verdictWrite.Close() }()
	cmd.ExtraFiles = []*os.File{ownUserNS, verdictRead}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:                 syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		GidMappingsEnableSetgroups: false,
	}
	host := regackNSHost(t)
	if err = cmd.Start(); err != nil {
		_ = verdictRead.Close()
		regackNSNotAvailable(t, "clone: "+err.Error())
		return
	}
	_ = verdictRead.Close()
	directChild, why := regackNSChildOfOwnUserNS(cmd.Process.Pid, ownUserNS)
	verdict := "0"
	if directChild {
		verdict = "1"
	}
	_, writeErr := verdictWrite.Write([]byte(verdict))
	closeErr := verdictWrite.Close()
	waitErr := cmd.Wait()
	regackNSHostUnchanged(t, host)
	require.NoError(t, writeErr)
	require.NoError(t, closeErr)
	require.True(t, directChild, "kernel: the child's user namespace is not a direct child of this process's (%s)\nchild stdout:\n%s\nchild stderr:\n%s",
		why, stdout.String(), stderr.String())
	found := false
	for _, line := range strings.Split(stdout.String(), "\n") {
		if reason, ok := strings.CutPrefix(line, regackNSUnavailable); ok {
			regackNSNotAvailable(t, reason)
			return
		}
		if raw, ok := strings.CutPrefix(line, regackNSResult); ok {
			require.False(t, found, "more than one child result")
			require.NoError(t, json.Unmarshal([]byte(raw), out))
			found = true
		}
	}
	require.NoError(t, waitErr, "child stdout:\n%s\nchild stderr:\n%s", stdout.String(), stderr.String())
	require.True(t, found, "child produced no result\nstdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
}

func regackNSEmit(v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	fmt.Println(regackNSResult + string(raw))
}

// regackNSEnter proves containment, then prepares the child's private
// mounts: fresh tmpfs over /opt and /tmp, with this test's own coverage
// directory re-bound if it was under one of them (the one host path the
// child writes). It returns false after reporting unavailability.
func regackNSEnter(t *testing.T) bool {
	t.Helper()
	regackNSContained(t)
	unavailable := func(step string, err error) bool {
		fmt.Println(regackNSUnavailable + step + ": " + err.Error())
		t.SkipNow()
		return false
	}
	if os.Geteuid() != 0 {
		return unavailable("uid map", fmt.Errorf("euid %d", os.Geteuid()))
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return unavailable("private propagation", err)
	}
	cover := regackNSCoverDir()
	keep := -1
	if cover != "" {
		fd, err := unix.Open(cover, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		keep = fd
	}
	for _, target := range []string{"/opt", "/tmp"} {
		if err := unix.Mount("drwa-synthetic", target, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0755,size=64m"); err != nil {
			return unavailable("tmpfs "+target, err)
		}
	}
	require.NoError(t, os.Chmod("/tmp", 0o1777))
	if keep >= 0 {
		if strings.HasPrefix(cover, "/opt/") || strings.HasPrefix(cover, "/tmp/") {
			require.NoError(t, os.MkdirAll(cover, 0o755))
			require.NoError(t, unix.Mount(fmt.Sprintf("/proc/self/fd/%d", keep), cover, "", unix.MS_BIND, ""))
		}
		require.NoError(t, unix.Close(keep))
	}
	_, err := os.Lstat(registrationSourceRelease)
	require.True(t, os.IsNotExist(err), "private /opt must start empty")
	_, err = os.Lstat(registrationPrivateSocket)
	require.True(t, os.IsNotExist(err), "private /tmp must start empty")
	return true
}

// regackNSBindFile binds source (for example /proc/self/exe) onto target.
func regackNSBindFile(t *testing.T, source, target string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(target), 0o755))
	if _, err := os.Lstat(target); os.IsNotExist(err) {
		require.NoError(t, os.WriteFile(target, nil, 0o755))
	}
	require.NoError(t, unix.Mount(source, target, "", unix.MS_BIND, ""))
}

func regackNSUnmount(t *testing.T, target string) {
	t.Helper()
	require.NoError(t, unix.Unmount(target, unix.MNT_DETACH))
}

// regackNSBindRelease binds the stage at the fixed release path; readOnly
// remounts that bind read-only. It returns the release mount identifier.
func regackNSBindRelease(t *testing.T, readOnly bool) uint64 {
	t.Helper()
	require.NoError(t, os.MkdirAll(regackNSStage, 0o755))
	require.NoError(t, os.MkdirAll(registrationSourceRelease, 0o755))
	require.NoError(t, unix.Mount(regackNSStage, registrationSourceRelease, "", unix.MS_BIND, ""))
	if readOnly {
		regackNSRemountRelease(t, true)
	}
	return regackNSMountID(t, registrationSourceRelease)
}

func regackNSRemountRelease(t *testing.T, readOnly bool) {
	t.Helper()
	flags := uintptr(unix.MS_REMOUNT | unix.MS_BIND | unix.MS_NOSUID | unix.MS_NODEV)
	if readOnly {
		flags |= unix.MS_RDONLY
	}
	require.NoError(t, unix.Mount("", registrationSourceRelease, "", flags, ""))
}

func regackNSUnbindRelease(t *testing.T) {
	t.Helper()
	regackNSUnmount(t, registrationSourceRelease)
	require.NoError(t, os.Remove(registrationSourceRelease))
}

func regackNSMountID(t *testing.T, path string) uint64 {
	t.Helper()
	var sx unix.Statx_t
	require.NoError(t, unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &sx))
	require.NotZero(t, sx.Mask&unix.STATX_MNT_ID)
	return sx.Mnt_id
}

// regackNSTicks reads a process start time independently of the subject.
func regackNSTicks(t *testing.T, pid int) uint64 {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	require.NoError(t, err)
	fields := strings.Fields(string(raw[strings.LastIndexByte(string(raw), ')')+1:]))
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	require.NoError(t, err)
	return ticks
}

func regackNSNamespaces(t *testing.T) (mnt, netns, pid, user string) {
	t.Helper()
	read := func(name string) string {
		link, err := os.Readlink("/proc/self/ns/" + name)
		require.NoError(t, err)
		return link
	}
	return read("mnt"), read("net"), read("pid"), read("user")
}

func regackNSSubject(t *testing.T, pid int) registrationLocalSubject {
	t.Helper()
	mnt, netns, pidns, user := regackNSNamespaces(t)
	return registrationLocalSubject{GID: os.Getegid(), MountNS: mnt, NetNS: netns, PID: pid, PIDNS: pidns,
		StartTicks: regackNSTicks(t, pid), UID: os.Geteuid(), UserNS: user}
}

// regackNSFile is one synthetic fixture file; nil data with no link removes it.
type regackNSFile struct {
	data []byte
	mode os.FileMode
	link string
}

// regackNSSpec describes the synthetic release. Tamper hooks change exactly
// one input after the consistent digests are computed.
type regackNSSpec struct {
	packageRoot   string
	anchorCount   string
	roles         []registrationSourceRole
	indexTamper   func(lines []string) []string
	manifest      func(m map[string]any)
	admitted      func(a map[string]any)
	operator      func(o map[string]any)
	override      map[string]*regackNSFile
	records       map[string][]byte
	omitLifecycle bool
}

// regackNSTree is a built synthetic release plus its expected digests.
type regackNSTree struct {
	files                                    map[string]*regackNSFile
	manifestSHA, runtimeSHA, startupSHA      string
	commandSHA, identitySHA, anchor, rawPath string
}

func regackNSBuild(spec regackNSSpec) regackNSTree {
	if spec.packageRoot == "" {
		spec.packageRoot = regackNSPackage
	}
	if spec.anchorCount == "" {
		spec.anchorCount = "7"
	}
	files := map[string]*regackNSFile{}
	put := func(path string, raw []byte) { files[path] = &regackNSFile{data: raw, mode: 0o644} }
	root := filepath.Dir(spec.packageRoot)
	script := []byte("// synthetic test fixture; not an operator script\n")
	proof := []byte("# synthetic test fixture; not a lifecycle proof\n")
	node := []byte(regackNSNode + "\n")
	startup := []byte("{\"synthetic\":\"startup record fixture\"}\n")
	identity := []byte("synthetic deployment identity fixture")
	put(filepath.Join(root, regackNSCommand), script)
	put(filepath.Join(root, "lifecycle-proof.py"), proof)
	put(filepath.Join(root, "runner-node.txt"), node)
	put(filepath.Join(spec.packageRoot, regackNSStartup), startup)
	put(filepath.Join(spec.packageRoot, regackNSIdent), identity)
	lines := []string{
		regackNSSum(script) + "  " + regackNSCommand,
		regackNSSum(node) + "  runner-node.txt",
		regackNSSum(proof) + "  lifecycle-proof.py",
	}
	if spec.indexTamper != nil {
		lines = spec.indexTamper(lines)
	}
	index := []byte(strings.Join(lines, "\n") + "\n")
	put(filepath.Join(root, "lifecycle-runtime.sha256"), index)
	tree := regackNSTree{runtimeSHA: regackNSSum(index), startupSHA: regackNSSum(startup), commandSHA: regackNSSum(script), identitySHA: regackNSSum(identity)}
	tree.anchor = tree.startupSHA + ":" + spec.anchorCount + ":" + filepath.Join(spec.packageRoot, regackNSStartup)
	roles := spec.roles
	if roles == nil {
		roles = []registrationSourceRole{}
	}
	manifest := map[string]any{
		"package_root":             spec.packageRoot,
		"lifecycle_runtime_sha256": tree.runtimeSHA,
		"native_package_identity":  map[string]any{"sha256": regackNSSum([]byte("synthetic native package"))},
		"members": map[string]any{
			regackNSStartup: map[string]any{"sha256": tree.startupSHA},
			regackNSIdent:   map[string]any{"sha256": tree.identitySHA},
		},
		"operator_env": map[string]any{"NATIVE_DRWA_STARTUP_RECORD": tree.anchor},
		"roles":        roles,
	}
	if spec.omitLifecycle {
		delete(manifest, "lifecycle_runtime_sha256")
	}
	if spec.manifest != nil {
		spec.manifest(manifest)
	}
	manifestRaw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		panic(err)
	}
	tree.rawPath = filepath.Join(root, "manifest.json")
	put(tree.rawPath, manifestRaw)
	tree.manifestSHA = regackNSSum(manifestRaw)
	admitted := map[string]any{"path": tree.rawPath, "sha256": tree.manifestSHA}
	if spec.admitted != nil {
		spec.admitted(admitted)
	}
	operator := map[string]any{"mode": "original", "startup_anchor": tree.anchor}
	if spec.operator != nil {
		spec.operator(operator)
	}
	for name, value := range map[string]map[string]any{"manifest.json": admitted, "operator.json": operator} {
		raw, err := json.Marshal(value)
		if err != nil {
			panic(err)
		}
		put(filepath.Join(regackNSStage, name), raw)
	}
	for name, raw := range spec.records {
		put(filepath.Join(regackNSStage, name), raw)
	}
	for path, file := range spec.override {
		files[path] = file
	}
	tree.files = files
	return tree
}

// regackNSWrite materializes tree inside the private tmpfs (child only).
func regackNSWrite(t *testing.T, tree regackNSTree) {
	t.Helper()
	paths := make([]string, 0, len(tree.files))
	for path := range tree.files {
		require.True(t, strings.HasPrefix(path, "/opt/"), "fixture outside the private /opt: %s", path)
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		file := tree.files[path]
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			require.NoError(t, err)
		}
		switch {
		case file == nil || (file.data == nil && file.link == ""):
		case file.link != "":
			require.NoError(t, os.Symlink(file.link, path))
		default:
			require.NoError(t, os.WriteFile(path, file.data, file.mode))
			require.NoError(t, os.Chmod(path, file.mode))
		}
	}
}

func regackNSGrant(v any) []byte {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(raw, '\n')
}

// regackNSClient drives one re-executed client process over a line protocol.
type regackNSClient struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Scanner
}

func regackNSStartClient(t *testing.T, args ...string) *regackNSClient {
	t.Helper()
	return regackNSStartProcess(t, regackNSNode, append([]string{regackNSNode, regackNSScript}, args...), nil)
}

// regackNSStartProcess re-executes this test binary from image with exactly
// argv in the client role, optionally inheriting extra descriptors.
func regackNSStartProcess(t *testing.T, image string, argv []string, extra []*os.File) *regackNSClient {
	t.Helper()
	cmd := exec.Command(image)
	cmd.Args = argv
	cmd.ExtraFiles = extra
	var env []string
	for _, kv := range regackNSEnviron() {
		if !strings.HasPrefix(kv, "GOCOVERDIR=") {
			env = append(env, kv)
		}
	}
	cmd.Env = append(env, regackNSClientEnv+"=1")
	in, err := cmd.StdinPipe()
	require.NoError(t, err)
	out, err := cmd.StdoutPipe()
	require.NoError(t, err)
	cmd.Stderr = io.Discard
	require.NoError(t, cmd.Start())
	c := &regackNSClient{cmd: cmd, in: in, out: bufio.NewScanner(out)}
	c.out.Buffer(make([]byte, 1<<20), 1<<20)
	require.Equal(t, "ready", c.do(t, "ping"))
	t.Cleanup(func() { c.stop() })
	return c
}

func (c *regackNSClient) pid() int { return c.cmd.Process.Pid }

func (c *regackNSClient) do(t *testing.T, line string) string {
	t.Helper()
	_, err := io.WriteString(c.in, line+"\n")
	require.NoError(t, err)
	require.True(t, c.out.Scan(), "client ended: %v", c.out.Err())
	return c.out.Text()
}

func (c *regackNSClient) stop() {
	if c.cmd.ProcessState != nil {
		return
	}
	_, _ = io.WriteString(c.in, "exit\n")
	_ = c.in.Close()
	_ = c.cmd.Wait()
}

// regackNSClientMain is the client role. Commands: ping, dial [path],
// send <hex>, closewrite, read, close, exit.
func regackNSClientMain(in io.Reader, out io.Writer) int {
	scanner := bufio.NewScanner(in)
	var conn *net.UnixConn
	reply := func(s string) { _, _ = fmt.Fprintln(out, s) }
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "ping":
			reply("ready")
		case "dial":
			path := registrationPrivateSocket
			if len(fields) > 1 {
				path = fields[1]
			}
			c, err := net.DialUnix("unix", nil, &net.UnixAddr{Net: "unix", Name: path})
			if err != nil {
				reply("dial-error")
				continue
			}
			conn = c
			reply("dialed")
		case "send":
			raw, err := hex.DecodeString(fields[1])
			if err == nil {
				_, err = conn.Write(raw)
			}
			if err != nil {
				reply("send-error")
				continue
			}
			reply("sent")
		case "closewrite":
			_ = conn.CloseWrite()
			reply("closed-write")
		case "read":
			_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
			raw, err := io.ReadAll(conn)
			state := "eof"
			if err != nil {
				state = "error"
			}
			reply("read " + state + " " + hex.EncodeToString(raw))
		case "close":
			_ = conn.Close()
			reply("closed")
		case "exit":
			return 0
		}
	}
	return 0
}
