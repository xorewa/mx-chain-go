//go:build linux

package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const registrationSourceRelease = "/opt/original-generation-release"

type registrationLocalSubject struct {
	GID        int    `json:"gid"`
	MountNS    string `json:"mountns"`
	NetNS      string `json:"netns"`
	PID        int    `json:"pid"`
	PIDNS      string `json:"pidns"`
	StartTicks uint64 `json:"start_ticks"`
	UID        int    `json:"uid"`
	UserNS     string `json:"userns"`
}

type registrationLocalGrant struct {
	BackingPath  string                   `json:"backing_path"`
	BackingMount uint64                   `json:"backing_mount_id"`
	ChainID      string                   `json:"chain_id"`
	Identity     string                   `json:"deployment_identity_sha256"`
	Device       uint64                   `json:"device"`
	Inode        uint64                   `json:"inode"`
	ReleaseMount uint64                   `json:"release_mount_id"`
	Role         string                   `json:"role"`
	Subject      registrationLocalSubject `json:"subject"`
	Startup      string                   `json:"startup_record_sha256"`
}

type registrationSourceMount struct {
	device, inode, mount uint64
	readonly             bool
}

func registrationSourceStat(fd int) (registrationSourceMount, error) {
	var st unix.Stat_t
	var fs unix.Statfs_t
	var sx unix.Statx_t
	if err := unix.Fstat(fd, &st); err != nil {
		return registrationSourceMount{}, registrationLocalReadFault("registration source stat", err)
	}
	if int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid() {
		return registrationSourceMount{}, ErrRegistrationAckUnavailable
	}
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return registrationSourceMount{}, registrationLocalReadFault("registration source filesystem", err)
	}
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &sx); err != nil {
		return registrationSourceMount{}, registrationLocalReadFault("registration source mount", err)
	}
	if sx.Mask&unix.STATX_MNT_ID == 0 {
		return registrationSourceMount{}, ErrRegistrationAckUnavailable
	}
	return registrationSourceMount{uint64(st.Dev), uint64(st.Ino), sx.Mnt_id, fs.Flags&unix.ST_RDONLY != 0}, nil
}

func registrationSourceDirectory(path string) (registrationSourceMount, error) {
	fd, e := unix.Open(path, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return registrationSourceMount{}, registrationLocalReadFault("registration source directory", e)
	}
	defer unix.Close(fd)
	return registrationSourceStat(fd)
}

// errRegistrationSourceUnpublished is the refusal for an admission record
// the operator has not published in the release view. It is no fault of
// this node: the operator publishes manifest.json only for a package with a
// private lifecycle client (an ordinary or readiness package has none), and
// a <role>.json or client grant only after the named process exists.
var errRegistrationSourceUnpublished = ErrRegistrationAckSourceUnpublished

// registrationSourceUnpublished reports the release view of an ordinary or
// readiness package: mounted read-only, with no private native source
// admission record. The operator publishes manifest.json there only for a
// package with a private lifecycle client, once, before the node process
// starts (launch_startup_view.py publish_private_source_manifest), so the
// answer holds for this process. Any other state, an absent release view or
// a read fault included, is not this answer: the caller keeps its binding,
// whose authorization classifies that state at each use.
func registrationSourceUnpublished() bool {
	fd, e := unix.Open(registrationSourceRelease, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return false
	}
	defer unix.Close(fd)
	release, e := registrationSourceStat(fd)
	if e != nil || !release.readonly {
		return false
	}
	var admitted struct {
		Path string `json:"path"`
		SHA  string `json:"sha256"`
	}
	_, e = registrationSourcePublishedRecord(fd, release.mount, "manifest.json", &admitted)
	return errors.Is(e, errRegistrationSourceUnpublished)
}

// registrationGrantElsewhere reports that this owning observer's role has a
// fully verified published grant that names an earlier process. The
// operator issues one grant per role, for that role's first process
// (launch_startup_view.py publisher), into a view the node can only read;
// an original start waits for its own matching grant
// (node/drwaOriginalStartup_linux.go). A role restarted as a new process (a
// persisted start) therefore never receives a grant: its authorization
// would refuse every use. Only a grant that every authorization check
// accepts (verifyRegistrationGrant, the same backing directory) and whose
// subject started before this process is this answer; an absent,
// unreadable or malformed grant, or one naming this or a later process, is
// not, and the caller keeps its binding (fail closed).
func (s *registrationLocalSource) registrationGrantElsewhere(shard uint32) bool {
	if s == nil || shard >= 3 {
		return false
	}
	fd, e := unix.Open(registrationSourceRelease, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return false
	}
	defer unix.Close(fd)
	v, e := s.verifyRegistrationGrant(fd, shard, true, true, os.ReadFile)
	if e != nil || registrationSourceBacking(v.grant, v.database, true) != nil {
		return false
	}
	sub := v.grant.Subject
	if sub.PID <= 1 || sub.StartTicks == 0 || sub.UID != os.Geteuid() || sub.GID != os.Getegid() {
		return false
	}
	ticks, e := registrationSourceTicks("/proc/self")
	return e == nil && sub.StartTicks < ticks
}

// registrationSourceRecord reads a record the original start requires
// (operator.json). Its absence is this node's release-view fault.
func registrationSourceRecord(releaseFD int, mount uint64, name string, out any) ([]byte, error) {
	return registrationSourceRecordRead(releaseFD, mount, name, out, false)
}

// registrationSourcePublishedRecord reads a record the operator publishes
// conditionally or after the process it names exists. Its absence is a
// refusal (errRegistrationSourceUnpublished); every other failure keeps the
// class of registrationSourceRecord.
func registrationSourcePublishedRecord(releaseFD int, mount uint64, name string, out any) ([]byte, error) {
	return registrationSourceRecordRead(releaseFD, mount, name, out, true)
}

func registrationSourceRecordRead(releaseFD int, mount uint64, name string, out any, published bool) ([]byte, error) {
	fd, e := unix.Openat(releaseFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		if published && errors.Is(e, unix.ENOENT) {
			return nil, errRegistrationSourceUnpublished
		}
		return nil, registrationLocalReadFault("registration source record", e)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	info, e := registrationSourceStat(fd)
	if e != nil {
		return nil, e
	}
	if !info.readonly || info.mount != mount {
		return nil, ErrRegistrationAckUnavailable
	}
	if e = unix.Fstat(fd, &st); e != nil {
		return nil, registrationLocalReadFault("registration source record stat", e)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 || st.Size <= 0 || st.Size > 4096 {
		return nil, ErrRegistrationAckUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil {
		return nil, registrationLocalReadFault("registration source record bytes", e)
	}
	if int64(len(raw)) != st.Size || json.Unmarshal(raw, out) != nil {
		return nil, ErrRegistrationAckUnavailable
	}
	return raw, nil
}

type registrationSourceRole struct {
	ID   string   `json:"id"`
	Argv []string `json:"argv"`
}
type registrationSourceManifest struct {
	PackageRoot      string `json:"package_root"`
	LifecycleRuntime string `json:"lifecycle_runtime_sha256"`
	Native           struct {
		SHA string `json:"sha256"`
	} `json:"native_package_identity"`
	Members map[string]struct {
		SHA string `json:"sha256"`
	} `json:"members"`
	Env   map[string]string        `json:"operator_env"`
	Roles []registrationSourceRole `json:"roles"`
}

func registrationSourceFlag(args []string, flag string) string {
	idx := slices.Index(args, flag)
	if idx < 0 || idx+1 >= len(args) || slices.Contains(args[idx+1:], flag) {
		return ""
	}
	return args[idx+1]
}

func registrationSourceSelect(roles []registrationSourceRole, shard uint32) (registrationSourceRole, int, error) {
	destination := strconv.FormatUint(uint64(shard), 10)
	if shard == 4294967295 {
		destination = "metachain"
	}
	destinations := map[string]bool{}
	ids := map[string]bool{}
	ports := map[int]bool{}
	var chosen registrationSourceRole
	var port int
	for _, role := range roles {
		if !strings.HasPrefix(role.ID, "observer") {
			continue
		}
		id, e := strconv.ParseUint(strings.TrimPrefix(role.ID, "observer"), 10, 16)
		if e != nil || fmt.Sprintf("observer%d", id) != role.ID || ids[role.ID] {
			return chosen, 0, ErrRegistrationAckUnavailable
		}
		ids[role.ID] = true
		dest := registrationSourceFlag(role.Argv, "-destination-shard-as-observer")
		if (dest != "0" && dest != "1" && dest != "2" && dest != "metachain") || destinations[dest] {
			return chosen, 0, ErrRegistrationAckUnavailable
		}
		destinations[dest] = true
		rest := registrationSourceFlag(role.Argv, "-rest-api-interface")
		if !strings.HasPrefix(rest, "127.0.0.1:") {
			return chosen, 0, ErrRegistrationAckUnavailable
		}
		p, e := strconv.Atoi(strings.TrimPrefix(rest, "127.0.0.1:"))
		if e != nil || p <= 0 || p > 65535 || ports[p] || fmt.Sprintf("127.0.0.1:%d", p) != rest {
			return chosen, 0, ErrRegistrationAckUnavailable
		}
		ports[p] = true
		if dest == destination {
			chosen = role
			port = p
		}
	}
	if len(destinations) != 4 || port == 0 {
		return chosen, 0, ErrRegistrationAckUnavailable
	}
	return chosen, port, nil
}

func registrationSourceTicks(proc string) (uint64, error) {
	raw, e := os.ReadFile(proc + "/stat")
	if e != nil {
		return 0, registrationLocalReadFault("registration source process stat", e)
	}
	end := bytes.LastIndexByte(raw, ')')
	if end < 0 {
		return 0, ErrRegistrationAckUnavailable
	}
	fields := bytes.Fields(raw[end+1:])
	if len(fields) <= 19 {
		return 0, ErrRegistrationAckUnavailable
	}
	return strconv.ParseUint(string(fields[19]), 10, 64)
}

// registrationSourceSubjectGone reports whether a read of a peer role's
// granted process entry failed because that process no longer exists (it
// exited or restarted under a new pid): a refusal, not this node's fault.
// This node's own process entry always exists; its failure keeps its class.
func registrationSourceSubjectGone(e error, self bool) bool {
	return !self && (errors.Is(e, unix.ENOENT) || errors.Is(e, unix.ESRCH))
}

func registrationSourceLive(grant registrationLocalGrant, role registrationSourceRole, root string, port int, self bool) (string, error) {
	sub := grant.Subject
	if sub.PID <= 1 || sub.StartTicks == 0 || sub.UID != os.Geteuid() || sub.GID != os.Getegid() || (self && sub.PID != os.Getpid()) {
		return "", ErrRegistrationAckUnavailable
	}
	proc := fmt.Sprintf("/proc/%d", sub.PID)
	ticks, e := registrationSourceTicks(proc)
	if registrationSourceSubjectGone(e, self) {
		return "", ErrRegistrationAckUnavailable
	}
	if e != nil || ticks != sub.StartTicks {
		return "", keepNodeLocalFault(e, ErrRegistrationAckUnavailable)
	}
	for _, ns := range []struct{ name, value string }{{"mnt", sub.MountNS}, {"net", sub.NetNS}, {"user", sub.UserNS}, {"pid", sub.PIDNS}} {
		actual, e := os.Readlink(proc + "/ns/" + ns.name)
		current, ce := os.Readlink("/proc/self/ns/" + ns.name)
		if registrationSourceSubjectGone(e, self) {
			return "", ErrRegistrationAckUnavailable
		}
		if e != nil {
			return "", registrationLocalReadFault("registration source namespace", e)
		}
		if ce != nil {
			return "", registrationLocalReadFault("registration current namespace", ce)
		}
		if actual != ns.value || current != actual {
			return "", ErrRegistrationAckUnavailable
		}
	}
	status, e := os.ReadFile(proc + "/status")
	if registrationSourceSubjectGone(e, self) {
		return "", ErrRegistrationAckUnavailable
	}
	if e != nil {
		return "", registrationLocalReadFault("registration source process status", e)
	}
	found := 0
	for _, line := range strings.Split(string(status), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[0] == "Uid:" || fields[0] == "Gid:" {
			expected := sub.UID
			if fields[0] == "Gid:" {
				expected = sub.GID
			}
			if fields[2] != strconv.Itoa(expected) {
				return "", ErrRegistrationAckUnavailable
			}
			found++
		}
	}
	if found != 2 {
		return "", ErrRegistrationAckUnavailable
	}
	actual, e := os.Stat(proc + "/exe")
	expected, ee := os.Stat(filepath.Join(root, "node", "node"))
	if registrationSourceSubjectGone(e, self) {
		return "", ErrRegistrationAckUnavailable
	}
	if e != nil {
		return "", registrationLocalReadFault("registration source image", e)
	}
	if ee != nil {
		return "", registrationLocalReadFault("registration expected image", ee)
	}
	if !os.SameFile(actual, expected) {
		return "", ErrRegistrationAckUnavailable
	}
	cmd, e := os.ReadFile(proc + "/cmdline")
	idx := slices.Index(role.Argv, "./node")
	if registrationSourceSubjectGone(e, self) {
		return "", ErrRegistrationAckUnavailable
	}
	if e != nil {
		return "", registrationLocalReadFault("registration source command", e)
	}
	if idx < 0 || !bytes.Equal(cmd, []byte(strings.Join(role.Argv[idx:], "\x00")+"\x00")) {
		return "", ErrRegistrationAckUnavailable
	}
	portSuffix := fmt.Sprintf(":%04X", port)
	var inode string
	for _, file := range []string{"tcp", "tcp6"} {
		raw, e := os.ReadFile(proc + "/net/" + file)
		if registrationSourceSubjectGone(e, self) {
			return "", ErrRegistrationAckUnavailable
		}
		if e != nil {
			return "", registrationLocalReadFault("registration source listener metadata", e)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 10 || !strings.HasSuffix(fields[1], portSuffix) || fields[3] != "0A" {
				continue
			}
			if file != "tcp" || fields[1] != "0100007F"+portSuffix || inode != "" || fields[9] == "0" {
				return "", ErrRegistrationAckUnavailable
			}
			if _, e = strconv.ParseUint(fields[9], 10, 64); e != nil {
				return "", ErrRegistrationAckUnavailable
			}
			inode = fields[9]
		}
	}
	if inode == "" {
		return "", ErrRegistrationAckUnavailable
	}
	fds, e := os.ReadDir(proc + "/fd")
	if registrationSourceSubjectGone(e, self) {
		return "", ErrRegistrationAckUnavailable
	}
	if e != nil {
		return "", registrationLocalReadFault("registration source descriptors", e)
	}
	held := false
	for _, fd := range fds {
		link, e := os.Readlink(proc + "/fd/" + fd.Name())
		if e == nil && link == "socket:["+inode+"]" {
			held = true
			break
		}
	}
	ticks, e = registrationSourceTicks(proc)
	if registrationSourceSubjectGone(e, self) {
		return "", ErrRegistrationAckUnavailable
	}
	if !held || e != nil || ticks != sub.StartTicks {
		return "", keepNodeLocalFault(e, ErrRegistrationAckUnavailable)
	}
	return fmt.Sprintf("%d:%d:%s", sub.PID, sub.StartTicks, inode), nil
}

func (s *registrationLocalSource) authorizeRole(shard uint32, self bool) (privateRegistrationRole, error) {
	if self && shard != 4294967295 {
		return privateRegistrationRole{}, ErrRegistrationAckUnavailable
	}
	return s.authorizeRegistrationRole(shard, self, false)
}

// authorizeOwningShard is only the original local source application owner.
// It cannot substitute for the existing metachain client authorization.
func (s *registrationLocalSource) authorizeOwningShard(shard uint32) error {
	if shard >= 3 {
		return ErrRegistrationAckUnavailable
	}
	_, err := s.authorizeRegistrationRole(shard, true, true)
	return err
}

func (s *registrationLocalSource) authorizeRegistrationRole(shard uint32, self, owningShard bool) (privateRegistrationRole, error) {
	return s.authorizeRegistrationRoleRead(shard, self, owningShard, os.ReadFile)
}

func (s *registrationLocalSource) authorizeRegistrationRoleRead(shard uint32, self, owningShard bool, readFile func(string) ([]byte, error)) (privateRegistrationRole, error) {
	var none privateRegistrationRole
	if readFile == nil {
		return none, ErrRegistrationAckUnavailable
	}
	fd, e := unix.Open(registrationSourceRelease, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return none, registrationLocalReadFault("registration release directory", e)
	}
	defer unix.Close(fd)
	v, e := s.verifyRegistrationGrant(fd, shard, self, owningShard, readFile)
	if e != nil {
		return none, e
	}
	if e = registrationSourceBacking(v.grant, v.database, self); e != nil {
		return none, e
	}
	live, e := registrationSourceLive(v.grant, v.role, v.root, v.port, self)
	if e != nil {
		return none, e
	}
	after, e := registrationSourceDirectory(registrationSourceRelease)
	if e != nil || after != v.release {
		return none, keepNodeLocalFault(e, ErrRegistrationAckUnavailable)
	}
	return privateRegistrationRole{port: v.port, identity: live}, nil
}

// registrationVerifiedGrant is a role's published grant with the release
// view, manifest role and port that admit it.
type registrationVerifiedGrant struct {
	release  registrationSourceMount
	role     registrationSourceRole
	port     int
	root     string
	database string
	grant    registrationLocalGrant
}

// verifyRegistrationGrant runs every check of the release view, the
// admitted manifest, the operator record, the selected role and that role's
// published grant (its canonical encoding, role, chain, startup record,
// deployment identity, release mount and backing path). The authorization
// and the restarted-process gate (registrationGrantElsewhere) use it alike;
// neither has a weaker copy.
func (s *registrationLocalSource) verifyRegistrationGrant(fd int, shard uint32, self, owningShard bool, readFile func(string) ([]byte, error)) (registrationVerifiedGrant, error) {
	var none registrationVerifiedGrant
	release, e := registrationSourceStat(fd)
	if e != nil || !release.readonly {
		return none, keepNodeLocalFault(e, ErrRegistrationAckUnavailable)
	}
	var admitted struct {
		Path string `json:"path"`
		SHA  string `json:"sha256"`
	}
	if _, e = registrationSourcePublishedRecord(fd, release.mount, "manifest.json", &admitted); e != nil {
		return none, e
	}
	if !filepath.IsAbs(admitted.Path) || filepath.Clean(admitted.Path) != admitted.Path {
		return none, ErrRegistrationAckUnavailable
	}
	actualPath, e := filepath.EvalSymlinks(admitted.Path)
	if e != nil || actualPath != admitted.Path {
		if e != nil {
			return none, registrationLocalReadFault("registration admitted manifest path", e)
		}
		return none, ErrRegistrationAckUnavailable
	}
	raw, e := readFile(admitted.Path)
	sum := sha256.Sum256(raw)
	var manifest registrationSourceManifest
	if e != nil {
		return none, registrationLocalReadFault("registration admitted manifest", e)
	}
	if hex.EncodeToString(sum[:]) != admitted.SHA || json.Unmarshal(raw, &manifest) != nil {
		return none, ErrRegistrationAckUnavailable
	}
	if _, e = registrationHex(manifest.Native.SHA, 32); e != nil {
		return none, e
	}
	if !filepath.IsAbs(manifest.PackageRoot) || filepath.Clean(manifest.PackageRoot) != manifest.PackageRoot {
		return none, ErrRegistrationAckUnavailable
	}
	actualPath, e = filepath.EvalSymlinks(manifest.PackageRoot)
	if e != nil || actualPath != manifest.PackageRoot {
		if e != nil {
			return none, registrationLocalReadFault("registration package path", e)
		}
		return none, ErrRegistrationAckUnavailable
	}
	var operator struct {
		Mode   string `json:"mode"`
		Anchor string `json:"startup_anchor"`
	}
	if _, e = registrationSourceRecord(fd, release.mount, "operator.json", &operator); e != nil {
		return none, e
	}
	anchor := strings.SplitN(operator.Anchor, ":", 3)
	if operator.Mode != "original" || len(anchor) != 3 || operator.Anchor != manifest.Env["NATIVE_DRWA_STARTUP_RECORD"] ||
		anchor[2] != filepath.Join(manifest.PackageRoot, "node/config/drwa-startup-record.json") ||
		manifest.Members["node/config/drwa-startup-record.json"].SHA != anchor[0] {
		return none, ErrRegistrationAckUnavailable
	}
	if _, e = registrationHex(anchor[0], 32); e != nil {
		return none, e
	}
	if n, e := strconv.ParseUint(anchor[1], 10, 64); e != nil || n == 0 {
		return none, ErrRegistrationAckUnavailable
	}
	identity := manifest.Members["node/config/deployment-identity.bin"].SHA
	if _, e = registrationHex(identity, 32); e != nil {
		return none, e
	}
	role, port, e := registrationSourceSelect(manifest.Roles, shard)
	if e != nil {
		return none, e
	}
	working := filepath.Join(manifest.PackageRoot, "node_working_dirs", role.ID)
	database := filepath.Join(working, "db/local-testnet")
	if registrationSourceFlag(role.Argv, "--drwa-startup-record") != operator.Anchor ||
		registrationSourceFlag(role.Argv, "-working-directory") != working ||
		(self && (database != s.database || (!owningShard && role.ID != "observer3") ||
			(owningShard && role.ID != fmt.Sprintf("observer%d", shard)))) {
		return none, ErrRegistrationAckUnavailable
	}
	var grant registrationLocalGrant
	encoded, e := registrationSourcePublishedRecord(fd, release.mount, role.ID+".json", &grant)
	canonical, ce := json.MarshalIndent(grant, "", "  ")
	if e != nil {
		return none, e
	}
	if ce != nil || !bytes.Equal(encoded, append(canonical, '\n')) || grant.Role != role.ID || grant.ChainID != "local-testnet" ||
		grant.Startup != anchor[0] || grant.Identity != identity || grant.ReleaseMount != release.mount || grant.BackingPath != database {
		return none, ErrRegistrationAckUnavailable
	}
	return registrationVerifiedGrant{release: release, role: role, port: port, root: manifest.PackageRoot, database: database, grant: grant}, nil
}

// registrationSourceBacking checks the granted role's database directory
// against its grant.
func registrationSourceBacking(grant registrationLocalGrant, database string, self bool) error {
	db, e := registrationSourceDirectory(database)
	if !self && errors.Is(e, unix.ENOENT) {
		// A peer role's removed database directory is that peer's state.
		return registrationPeerRefusal("registration peer database directory", unix.ENOENT)
	}
	if e != nil || db.readonly || db.mount != grant.BackingMount || db.device != grant.Device || db.inode != grant.Inode {
		return keepNodeLocalFault(e, ErrRegistrationAckUnavailable)
	}
	return nil
}
