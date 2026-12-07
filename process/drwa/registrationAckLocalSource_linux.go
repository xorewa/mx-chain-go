//go:build linux

package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	if unix.Fstat(fd, &st) != nil || int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid() ||
		unix.Fstatfs(fd, &fs) != nil || unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &sx) != nil ||
		sx.Mask&unix.STATX_MNT_ID == 0 {
		return registrationSourceMount{}, ErrRegistrationAckUnavailable
	}
	return registrationSourceMount{uint64(st.Dev), uint64(st.Ino), sx.Mnt_id, fs.Flags&unix.ST_RDONLY != 0}, nil
}

func registrationSourceDirectory(path string) (registrationSourceMount, error) {
	fd, e := unix.Open(path, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return registrationSourceMount{}, ErrRegistrationAckUnavailable
	}
	defer unix.Close(fd)
	return registrationSourceStat(fd)
}

func registrationSourceRecord(releaseFD int, mount uint64, name string, out any) ([]byte, error) {
	fd, e := unix.Openat(releaseFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrRegistrationAckUnavailable
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	info, e := registrationSourceStat(fd)
	if e != nil || !info.readonly || info.mount != mount || unix.Fstat(fd, &st) != nil ||
		st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 || st.Size <= 0 || st.Size > 4096 {
		return nil, ErrRegistrationAckUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil || int64(len(raw)) != st.Size || json.Unmarshal(raw, out) != nil {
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
	end := bytes.LastIndexByte(raw, ')')
	if e != nil || end < 0 {
		return 0, ErrRegistrationAckUnavailable
	}
	fields := bytes.Fields(raw[end+1:])
	if len(fields) <= 19 {
		return 0, ErrRegistrationAckUnavailable
	}
	return strconv.ParseUint(string(fields[19]), 10, 64)
}

func registrationSourceLive(grant registrationLocalGrant, role registrationSourceRole, root string, port int, self bool) (string, error) {
	sub := grant.Subject
	if sub.PID <= 1 || sub.StartTicks == 0 || sub.UID != os.Geteuid() || sub.GID != os.Getegid() || (self && sub.PID != os.Getpid()) {
		return "", ErrRegistrationAckUnavailable
	}
	proc := fmt.Sprintf("/proc/%d", sub.PID)
	ticks, e := registrationSourceTicks(proc)
	if e != nil || ticks != sub.StartTicks {
		return "", ErrRegistrationAckUnavailable
	}
	for _, ns := range []struct{ name, value string }{{"mnt", sub.MountNS}, {"net", sub.NetNS}, {"user", sub.UserNS}, {"pid", sub.PIDNS}} {
		actual, e := os.Readlink(proc + "/ns/" + ns.name)
		current, ce := os.Readlink("/proc/self/ns/" + ns.name)
		if e != nil || ce != nil || actual != ns.value || current != actual {
			return "", ErrRegistrationAckUnavailable
		}
	}
	status, e := os.ReadFile(proc + "/status")
	if e != nil {
		return "", ErrRegistrationAckUnavailable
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
	if e != nil || ee != nil || !os.SameFile(actual, expected) {
		return "", ErrRegistrationAckUnavailable
	}
	cmd, e := os.ReadFile(proc + "/cmdline")
	idx := slices.Index(role.Argv, "./node")
	if e != nil || idx < 0 || !bytes.Equal(cmd, []byte(strings.Join(role.Argv[idx:], "\x00")+"\x00")) {
		return "", ErrRegistrationAckUnavailable
	}
	portSuffix := fmt.Sprintf(":%04X", port)
	var inode string
	for _, file := range []string{"tcp", "tcp6"} {
		raw, e := os.ReadFile(proc + "/net/" + file)
		if e != nil {
			return "", ErrRegistrationAckUnavailable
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
	if e != nil {
		return "", ErrRegistrationAckUnavailable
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
	if !held || e != nil || ticks != sub.StartTicks {
		return "", ErrRegistrationAckUnavailable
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
	var none privateRegistrationRole
	fd, e := unix.Open(registrationSourceRelease, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return none, ErrRegistrationAckUnavailable
	}
	defer unix.Close(fd)
	release, e := registrationSourceStat(fd)
	if e != nil || !release.readonly {
		return none, ErrRegistrationAckUnavailable
	}
	var admitted struct {
		Path string `json:"path"`
		SHA  string `json:"sha256"`
	}
	if _, e = registrationSourceRecord(fd, release.mount, "manifest.json", &admitted); e != nil {
		return none, e
	}
	if !filepath.IsAbs(admitted.Path) || filepath.Clean(admitted.Path) != admitted.Path {
		return none, ErrRegistrationAckUnavailable
	}
	actualPath, e := filepath.EvalSymlinks(admitted.Path)
	if e != nil || actualPath != admitted.Path {
		return none, ErrRegistrationAckUnavailable
	}
	raw, e := os.ReadFile(admitted.Path)
	sum := sha256.Sum256(raw)
	var manifest registrationSourceManifest
	if e != nil || hex.EncodeToString(sum[:]) != admitted.SHA || json.Unmarshal(raw, &manifest) != nil {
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
	encoded, e := registrationSourceRecord(fd, release.mount, role.ID+".json", &grant)
	canonical, ce := json.MarshalIndent(grant, "", "  ")
	if e != nil || ce != nil || !bytes.Equal(encoded, append(canonical, '\n')) || grant.Role != role.ID || grant.ChainID != "local-testnet" ||
		grant.Startup != anchor[0] || grant.Identity != identity || grant.ReleaseMount != release.mount || grant.BackingPath != database {
		return none, ErrRegistrationAckUnavailable
	}
	db, e := registrationSourceDirectory(database)
	if e != nil || db.readonly || db.mount != grant.BackingMount || db.device != grant.Device || db.inode != grant.Inode {
		return none, ErrRegistrationAckUnavailable
	}
	live, e := registrationSourceLive(grant, role, manifest.PackageRoot, port, self)
	if e != nil {
		return none, e
	}
	after, e := registrationSourceDirectory(registrationSourceRelease)
	if e != nil || after != release {
		return none, ErrRegistrationAckUnavailable
	}
	return privateRegistrationRole{port: port, identity: live}, nil
}
