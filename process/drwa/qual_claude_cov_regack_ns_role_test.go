//go:build linux

package drwa

// SYNTHETIC fixtures only. The namespace child is started with argv[0]
// "./node" and is itself the synthetic observer subject: its own image is
// bound at <package>/node/node, its own cmdline closes each synthetic role's
// argv, and it serves synthetic loopback REST responses. Nothing here is a
// real observer, release, chain identity or proof.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

var regackNSDestinations = []string{"0", "1", "2", "metachain"}

// regackNSREST is one synthetic observer REST behaviour. Each refusal case
// changes exactly one field of the accepted behaviour.
type regackNSREST struct {
	Height, After, Nonce, BlockNonce          uint64
	Value, Hash, Root, DataRoot               string
	ProofValue, BlockHash, Chain              string
	Status, Code, Error                       string
	Shard                                     *uint32
	Main, Data                                []string
	HTTPStatus, Pad                           int
	SecondFinalNonce                          uint64
	Redirect                                  bool
	DropConnection, TruncateBody, InvalidJSON bool
	FailPath                                  string
	// Location answers every request with a redirect to this peer-chosen
	// text; DropRequest closes the connection of the n-th request (1-based)
	// since the last reset (C22 round 3).
	Location         string
	DropRequest      int
	DuringBlock      func()
	DuringLastStatus func()
}

func regackNSAcceptedREST(shard uint32) regackNSREST {
	s := shard
	return regackNSREST{
		Height: 12, After: 12, Nonce: 10, BlockNonce: 10,
		Value:    hex.EncodeToString([]byte("synthetic registration value")),
		Hash:     regackNSSum([]byte("synthetic executed header")),
		Root:     regackNSSum([]byte("synthetic executed root")),
		DataRoot: regackNSSum([]byte("synthetic data trie root")),
		Chain:    "local-testnet", Status: "on-chain", Code: "successful", Shard: &s, HTTPStatus: http.StatusOK,
		Main: []string{hex.EncodeToString([]byte("synthetic main node a")), hex.EncodeToString([]byte("synthetic main node b"))},
		Data: []string{hex.EncodeToString([]byte("synthetic data node"))},
	}
}

// regackNSObserver is one synthetic loopback REST listener held by the child.
type regackNSObserver struct {
	mu       sync.Mutex
	listener *net.TCPListener
	server   *http.Server
	port     int
	rest     regackNSREST
	paths    []string
	finals   int
	statuses int
	requests int
}

func (o *regackNSObserver) reset(rest regackNSREST) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.rest, o.paths, o.finals, o.statuses, o.requests = rest, nil, 0, 0, 0
}

func (o *regackNSObserver) seen() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.paths...)
}

func (o *regackNSObserver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	rest := o.rest
	path := r.URL.Path
	if r.URL.RawQuery != "" {
		path += "?" + r.URL.RawQuery
	}
	o.paths = append(o.paths, path)
	o.requests++
	request := o.requests
	var data any
	lastStatus := false
	switch {
	case r.URL.Path == "/network/status":
		o.statuses++
		height := rest.Height
		if o.statuses > 1 {
			height = rest.After
			lastStatus = true
		}
		data = map[string]any{"status": map[string]any{"erd_highest_final_nonce": height}}
	case strings.HasPrefix(r.URL.Path, "/address/"):
		o.finals++
		nonce := rest.Nonce
		if o.finals > 1 && rest.SecondFinalNonce != 0 {
			nonce = rest.SecondFinalNonce
		}
		data = map[string]any{"value": rest.Value, "blockInfo": map[string]any{"nonce": nonce, "hash": rest.Hash, "rootHash": rest.Root}}
	case strings.HasPrefix(r.URL.Path, "/block/by-nonce/"):
		block := map[string]any{"nonce": rest.BlockNonce, "chainID": rest.Chain, "status": rest.Status, "hash": rest.BlockHash}
		if rest.BlockHash == "" {
			block["hash"] = rest.Hash
		}
		if rest.Shard != nil {
			block["shard"] = *rest.Shard
		}
		data = map[string]any{"block": block}
	case strings.HasPrefix(r.URL.Path, "/proof/root-hash/"):
		value := rest.ProofValue
		if value == "" {
			value = rest.Value
		}
		data = map[string]any{"value": value, "dataTrieRootHash": rest.DataRoot,
			"proofs": map[string]any{"mainProof": rest.Main, "dataTrieProof": rest.Data}}
	}
	o.mu.Unlock()
	if strings.HasPrefix(r.URL.Path, "/block/by-nonce/") && rest.DuringBlock != nil {
		rest.DuringBlock()
	}
	if lastStatus && rest.DuringLastStatus != nil {
		rest.DuringLastStatus()
	}
	if rest.DropRequest != 0 && request == rest.DropRequest {
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			panic(err)
		}
		_ = connection.Close()
		return
	}
	if rest.Location != "" {
		w.Header().Set("Location", rest.Location)
		w.WriteHeader(http.StatusFound)
		return
	}
	if r.URL.Path == "/network/status" && rest.DropConnection {
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			panic(err)
		}
		_ = connection.Close()
		return
	}
	if r.URL.Path == "/network/status" && rest.TruncateBody {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{"))
		return
	}
	if r.URL.Path == "/network/status" && rest.InvalidJSON {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{"))
		return
	}
	if rest.FailPath != "" && strings.HasPrefix(r.URL.Path, rest.FailPath) {
		http.Error(w, "synthetic refusal", http.StatusServiceUnavailable)
		return
	}
	if rest.Redirect {
		http.Redirect(w, r, "/network/status", http.StatusFound)
		return
	}
	raw, err := json.Marshal(map[string]any{"code": rest.Code, "error": rest.Error, "data": data})
	if err != nil {
		panic(err)
	}
	w.WriteHeader(rest.HTTPStatus)
	_, _ = w.Write(raw)
	_, _ = w.Write([]byte(strings.Repeat(" ", rest.Pad)))
}

// regackNSRoleFixture is the child's synthetic sealed release for four roles.
type regackNSRoleFixture struct {
	t         *testing.T
	observers []*regackNSObserver
	cmdline   []string
	release   uint64
	grants    map[string]registrationLocalGrant
	databases []string
}

func regackNSWorking(i int) string { return regackNSWorkingAt(regackNSPackage, i) }

func regackNSWorkingAt(root string, i int) string {
	return filepath.Join(root, "node_working_dirs", fmt.Sprintf("observer%d", i))
}

func regackNSDatabase(i int) string { return filepath.Join(regackNSWorking(i), "db/local-testnet") }

func (f *regackNSRoleFixture) roles(anchor string) []registrationSourceRole {
	return f.rolesAt(regackNSPackage, anchor)
}

func (f *regackNSRoleFixture) rolesAt(root, anchor string) []registrationSourceRole {
	var roles []registrationSourceRole
	for i, dest := range regackNSDestinations {
		argv := []string{"-destination-shard-as-observer", dest, "-rest-api-interface", fmt.Sprintf("127.0.0.1:%d", f.observers[i].port),
			"--drwa-startup-record", anchor, "-working-directory", regackNSWorkingAt(root, i)}
		roles = append(roles, registrationSourceRole{ID: fmt.Sprintf("observer%d", i), Argv: append(argv, f.cmdline...)})
	}
	return roles
}

// install writes the accepted (or one-input-changed) release and grants.
func (f *regackNSRoleFixture) install(mutate func(spec *regackNSSpec), grant func(name string, g *registrationLocalGrant)) {
	t := f.t
	spec := regackNSSpec{}
	anchor := regackNSBuild(spec).anchor
	spec.roles = f.roles(anchor)
	if mutate != nil {
		mutate(&spec)
	}
	tree := regackNSBuild(spec)
	regackNSWrite(t, tree)
	f.grants = map[string]registrationLocalGrant{}
	for i := range regackNSDestinations {
		name := fmt.Sprintf("observer%d", i)
		var st unix.Stat_t
		require.NoError(t, unix.Stat(f.databases[i], &st))
		g := registrationLocalGrant{BackingPath: f.databases[i], BackingMount: regackNSMountID(t, f.databases[i]), ChainID: "local-testnet",
			Identity: tree.identitySHA, Device: uint64(st.Dev), Inode: st.Ino, ReleaseMount: f.release, Role: name,
			Subject: regackNSSubject(t, os.Getpid()), Startup: tree.startupSHA}
		if grant != nil {
			grant(name, &g)
		}
		f.grants[name] = g
		require.NoError(t, os.WriteFile(filepath.Join(regackNSStage, name+".json"), regackNSGrant(g), 0o644))
	}
}

func regackNSNewRoleFixture(t *testing.T) *regackNSRoleFixture {
	t.Helper()
	raw, err := os.ReadFile("/proc/self/cmdline")
	require.NoError(t, err)
	f := &regackNSRoleFixture{t: t, cmdline: strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")}
	require.Equal(t, "./node", f.cmdline[0])
	for range regackNSDestinations {
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		o := &regackNSObserver{listener: listener, port: listener.Addr().(*net.TCPAddr).Port}
		o.server = &http.Server{Handler: o, ReadHeaderTimeout: time.Minute}
		go func() { _ = o.server.Serve(listener) }()
		f.observers = append(f.observers, o)
	}
	for i := range regackNSDestinations {
		f.databases = append(f.databases, regackNSDatabase(i))
		require.NoError(t, os.MkdirAll(f.databases[i], 0o755))
	}
	regackNSBindFile(t, "/proc/self/exe", filepath.Join(regackNSPackage, "node", "node"))
	require.NoError(t, os.WriteFile(regackNSOther, []byte("synthetic other image"), 0o755))
	require.NoError(t, os.MkdirAll(regackNSStage, 0o755))
	f.release = regackNSBindRelease(t, true)
	f.install(nil, nil)
	return f
}

// socketInode reads the listener's socket inode from its own descriptor.
func (o *regackNSObserver) socketInode(t *testing.T) string {
	t.Helper()
	raw, err := o.listener.SyscallConn()
	require.NoError(t, err)
	var link string
	require.NoError(t, raw.Control(func(fd uintptr) {
		link, err = os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	}))
	require.NoError(t, err)
	inode, ok := strings.CutPrefix(link, "socket:[")
	require.True(t, ok)
	return strings.TrimSuffix(inode, "]")
}

type regackNSRoleCase struct {
	Name     string
	Err      string
	Port     int
	Identity string
}

type regackNSRoleResult struct {
	PID      int
	Ticks    uint64
	Ports    []int
	Inodes   []string
	Cases    []regackNSRoleCase
	Requests int
}

func regackNSRole(name string, role privateRegistrationRole, err error) regackNSRoleCase {
	return regackNSRoleCase{Name: name, Err: regackNSErr(err), Port: role.port, Identity: role.identity}
}

// regackNSRoleRefusals change exactly one input of the accepted metachain
// self authorization (observer3, database observer3).
func regackNSRoleRefusals(f *regackNSRoleFixture) []struct {
	name     string
	spec     func(*regackNSSpec)
	grant    func(string, *registrationLocalGrant)
	mount    func() func()
	database string
} {
	meta := func(mutate func(g *registrationLocalGrant)) func(string, *registrationLocalGrant) {
		return func(name string, g *registrationLocalGrant) {
			if name == "observer3" {
				mutate(g)
			}
		}
	}
	argv := func(mutate func(argv []string) []string) func(*regackNSSpec) {
		return func(s *regackNSSpec) {
			roles := append([]registrationSourceRole(nil), s.roles...)
			roles[3].Argv = mutate(append([]string(nil), roles[3].Argv...))
			s.roles = roles
		}
	}
	other := regackNSSum([]byte("synthetic other"))
	alias := regackNSRoot + "/package-alias"
	aliasDatabase := func(i int) string { return filepath.Join(regackNSWorkingAt(alias, i), "db/local-testnet") }
	return []struct {
		name     string
		spec     func(*regackNSSpec)
		grant    func(string, *registrationLocalGrant)
		mount    func() func()
		database string
	}{
		{name: "release-writable", mount: func() func() {
			regackNSRemountRelease(f.t, false)
			return func() { regackNSRemountRelease(f.t, true) }
		}},
		{name: "manifest-record-absent", spec: func(s *regackNSSpec) {
			s.override = map[string]*regackNSFile{regackNSStage + "/manifest.json": nil}
		}},
		{name: "admitted-relative-path", spec: func(s *regackNSSpec) {
			s.admitted = func(a map[string]any) { a["path"] = "drwa-synthetic/manifest.json" }
		}},
		{name: "admitted-symlink", spec: func(s *regackNSSpec) {
			s.admitted = func(a map[string]any) { a["path"] = regackNSRoot + "/manifest-alias.json" }
			s.override = map[string]*regackNSFile{regackNSRoot + "/manifest-alias.json": {link: "manifest.json"}}
		}},
		{name: "admitted-digest-mismatch", spec: func(s *regackNSSpec) {
			s.admitted = func(a map[string]any) { a["sha256"] = other }
		}},
		{name: "native-identity-not-digest", spec: func(s *regackNSSpec) {
			s.manifest = func(m map[string]any) { m["native_package_identity"] = map[string]any{"sha256": "abcd"} }
		}},
		{name: "package-root-unclean", spec: func(s *regackNSSpec) {
			s.manifest = func(m map[string]any) { m["package_root"] = regackNSPackage + "/" }
		}},
		{name: "package-root-symlink", spec: func(s *regackNSSpec) {
			s.manifest = func(m map[string]any) { m["package_root"] = regackNSRoot + "/package-alias" }
			s.override = map[string]*regackNSFile{regackNSRoot + "/package-alias": {link: "package"}}
		}},
		// Every input is consistent with the alias path; the only defect is
		// that the package root resolves through a symlink.
		{name: "package-root-symlink-consistent", database: aliasDatabase(3), spec: func(s *regackNSSpec) {
			s.packageRoot = alias
			s.roles = f.rolesAt(alias, regackNSBuild(regackNSSpec{packageRoot: alias}).anchor)
			s.override = map[string]*regackNSFile{alias: {link: "package"}}
		}, grant: func(name string, g *registrationLocalGrant) {
			g.BackingPath = aliasDatabase(int(name[len(name)-1] - '0'))
		}},
		{name: "operator-absent", spec: func(s *regackNSSpec) {
			s.override = map[string]*regackNSFile{regackNSStage + "/operator.json": nil}
		}},
		{name: "operator-mode", spec: func(s *regackNSSpec) {
			s.operator = func(o map[string]any) { o["mode"] = "replacement" }
		}},
		{name: "anchor-record-path", spec: func(s *regackNSSpec) {
			anchor := regackNSBuild(regackNSSpec{}).anchor
			changed := strings.TrimSuffix(anchor, regackNSStartup) + "node/config/other.json"
			s.operator = func(o map[string]any) { o["startup_anchor"] = changed }
			s.manifest = func(m map[string]any) {
				m["operator_env"] = map[string]any{"NATIVE_DRWA_STARTUP_RECORD": changed}
			}
		}},
		{name: "anchor-member-digest", spec: func(s *regackNSSpec) {
			s.manifest = func(m map[string]any) {
				m["members"].(map[string]any)[regackNSStartup] = map[string]any{"sha256": other}
			}
		}},
		{name: "anchor-digest-not-hex", spec: func(s *regackNSSpec) {
			anchor := regackNSBuild(regackNSSpec{}).anchor
			changed := "XY" + anchor[2:]
			s.operator = func(o map[string]any) { o["startup_anchor"] = changed }
			s.manifest = func(m map[string]any) {
				m["operator_env"] = map[string]any{"NATIVE_DRWA_STARTUP_RECORD": changed}
				m["members"].(map[string]any)[regackNSStartup] = map[string]any{"sha256": changed[:64]}
			}
		}},
		{name: "anchor-count-zero", spec: func(s *regackNSSpec) {
			s.anchorCount = "0"
			s.roles = f.roles(regackNSBuild(regackNSSpec{anchorCount: "0"}).anchor)
		}},
		{name: "identity-member-absent", spec: func(s *regackNSSpec) {
			s.manifest = func(m map[string]any) { delete(m["members"].(map[string]any), regackNSIdent) }
		}},
		{name: "roles-three", spec: func(s *regackNSSpec) { s.roles = s.roles[:3] }},
		{name: "role-startup-flag", spec: argv(func(a []string) []string { a[5] = "other"; return a })},
		{name: "role-working-directory", spec: argv(func(a []string) []string { a[7] = regackNSWorking(2); return a })},
		{name: "role-argv-extra", spec: argv(func(a []string) []string { return append(a, "-extra") })},
		{name: "grant-absent", mount: func() func() {
			require.NoError(f.t, os.Remove(filepath.Join(regackNSStage, "observer3.json")))
			return func() {}
		}},
		// The same grant values in a compact (non-canonical) encoding: only
		// the canonical-bytes comparison refuses it.
		{name: "grant-not-canonical", mount: func() func() {
			raw, err := json.Marshal(f.grants["observer3"])
			require.NoError(f.t, err)
			require.NoError(f.t, os.WriteFile(filepath.Join(regackNSStage, "observer3.json"), append(raw, '\n'), 0o644))
			return func() {}
		}},
		{name: "grant-role", grant: meta(func(g *registrationLocalGrant) { g.Role = "observer2" })},
		{name: "grant-chain", grant: meta(func(g *registrationLocalGrant) { g.ChainID = "other-testnet" })},
		{name: "grant-startup", grant: meta(func(g *registrationLocalGrant) { g.Startup = other })},
		{name: "grant-identity", grant: meta(func(g *registrationLocalGrant) { g.Identity = other })},
		{name: "grant-release-mount", grant: meta(func(g *registrationLocalGrant) { g.ReleaseMount++ })},
		{name: "grant-backing-path", grant: meta(func(g *registrationLocalGrant) { g.BackingPath = regackNSDatabase(2) })},
		{name: "grant-backing-mount", grant: meta(func(g *registrationLocalGrant) { g.BackingMount++ })},
		{name: "grant-device", grant: meta(func(g *registrationLocalGrant) { g.Device++ })},
		{name: "grant-inode", grant: meta(func(g *registrationLocalGrant) { g.Inode++ })},
		{name: "subject-pid-one", grant: meta(func(g *registrationLocalGrant) { g.Subject.PID = 1 })},
		{name: "subject-start-ticks-zero", grant: meta(func(g *registrationLocalGrant) { g.Subject.StartTicks = 0 })},
		{name: "subject-uid", grant: meta(func(g *registrationLocalGrant) { g.Subject.UID = 1 })},
		{name: "subject-gid", grant: meta(func(g *registrationLocalGrant) { g.Subject.GID = 1 })},
		{name: "subject-pid-other", grant: meta(func(g *registrationLocalGrant) { g.Subject.PID = os.Getppid() })},
		{name: "subject-start-ticks", grant: meta(func(g *registrationLocalGrant) { g.Subject.StartTicks++ })},
		{name: "subject-net-namespace", grant: meta(func(g *registrationLocalGrant) { g.Subject.NetNS = "net:[1]" })},
		{name: "database-read-only", mount: func() func() {
			db := regackNSDatabase(3)
			require.NoError(f.t, unix.Mount(db, db, "", unix.MS_BIND, ""))
			require.NoError(f.t, unix.Mount("", db, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, ""))
			// Re-grant the new bind's mount id: only read-only-ness differs.
			g := f.grants["observer3"]
			g.BackingMount = regackNSMountID(f.t, db)
			require.NoError(f.t, os.WriteFile(filepath.Join(regackNSStage, "observer3.json"), regackNSGrant(g), 0o644))
			return func() { regackNSUnmount(f.t, db) }
		}},
		// A sibling process passes every live check (same image, exact argv,
		// namespaces, ids, and it holds the metachain listener through an
		// inherited descriptor) but is not this process: self refuses it.
		{name: "subject-sibling-holding-listener", mount: func() func() {
			file, err := f.observers[3].listener.File()
			require.NoError(f.t, err)
			sibling := regackNSStartProcess(f.t, filepath.Join(regackNSPackage, "node", "node"), f.cmdline, []*os.File{file})
			require.NoError(f.t, file.Close())
			g := f.grants["observer3"]
			g.Subject = regackNSSubject(f.t, sibling.pid())
			require.NoError(f.t, os.WriteFile(filepath.Join(regackNSStage, "observer3.json"), regackNSGrant(g), 0o644))
			return sibling.stop
		}},
		{name: "node-image-replaced", mount: func() func() {
			image := filepath.Join(regackNSPackage, "node", "node")
			regackNSBindFile(f.t, regackNSOther, image)
			return func() { regackNSUnmount(f.t, image) }
		}},
	}
}

func TestQualClaudeCovRegackNSAuthorizeRegistrationRole(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		f := regackNSNewRoleFixture(t)
		result := regackNSRoleResult{PID: os.Getpid(), Ticks: regackNSTicks(t, os.Getpid())}
		for _, o := range f.observers {
			result.Ports = append(result.Ports, o.port)
			result.Inodes = append(result.Inodes, o.socketInode(t))
		}
		meta := &registrationLocalSource{database: f.databases[3]}
		authorizeWith := func(name string, source *registrationLocalSource) {
			role, err := source.authorizeRegistrationRole(core.MetachainShardId, true, false)
			result.Cases = append(result.Cases, regackNSRole(name, role, err))
		}
		authorize := func(name string) { authorizeWith(name, meta) }
		authorize("meta-self")
		result.Cases = append(result.Cases, regackNSRoleCase{Name: "meta-authority", Err: regackNSErr(meta.authorizeMeta())})
		role, err := meta.authorizeRole(core.MetachainShardId, false)
		result.Cases = append(result.Cases, regackNSRole("meta-other", role, err))
		role, err = meta.authorizeRole(1, true)
		result.Cases = append(result.Cases, regackNSRole("shard-self-not-meta", role, err))
		role, err = meta.authorizeRegistrationRole(1, false, false)
		result.Cases = append(result.Cases, regackNSRole("shard1-other", role, err))
		role, err = meta.authorizeRegistrationRole(4, false, false)
		result.Cases = append(result.Cases, regackNSRole("shard-unknown", role, err))
		owning := &registrationLocalSource{database: f.databases[1]}
		result.Cases = append(result.Cases, regackNSRoleCase{Name: "owning-shard1", Err: regackNSErr(owning.authorizeOwningShard(1))})
		result.Cases = append(result.Cases, regackNSRoleCase{Name: "owning-shard1-other-database", Err: regackNSErr(meta.authorizeOwningShard(1))})
		result.Cases = append(result.Cases, regackNSRoleCase{Name: "owning-shard2-database1", Err: regackNSErr(owning.authorizeOwningShard(2))})
		result.Cases = append(result.Cases, regackNSRoleCase{Name: "owning-meta", Err: regackNSErr(owning.authorizeOwningShard(core.MetachainShardId))})
		result.Cases = append(result.Cases, regackNSRoleCase{Name: "meta-self-database1", Err: regackNSErr(owning.authorizeMeta())})
		for _, refusal := range regackNSRoleRefusals(f) {
			if refusal.spec != nil || refusal.grant != nil {
				f.install(refusal.spec, refusal.grant)
			}
			restore := func() {}
			if refusal.mount != nil {
				restore = refusal.mount()
			}
			source := meta
			if refusal.database != "" {
				source = &registrationLocalSource{database: refusal.database}
			}
			authorizeWith(refusal.name, source)
			restore()
			f.install(nil, nil)
		}
		// The release is unbound: the fixed path is absent.
		regackNSUnbindRelease(t)
		authorize("release-absent")
		f.release = regackNSBindRelease(t, true)
		f.install(nil, nil)
		authorize("meta-self-again")
		// The metachain listener is no longer held by the subject.
		require.NoError(t, f.observers[3].server.Close())
		authorize("listener-closed")
		for _, o := range f.observers {
			result.Requests += len(o.seen())
		}
		regackNSEmit(result)
		return
	}
	var result regackNSRoleResult
	regackNSSpawn(t, "./node", &result)
	require.Len(t, result.Ports, 4)
	require.Len(t, result.Inodes, 4)
	identity := func(i int) string { return fmt.Sprintf("%d:%d:%s", result.PID, result.Ticks, result.Inodes[i]) }
	accepted := func(name string, i int) regackNSRoleCase {
		return regackNSRoleCase{Name: name, Port: result.Ports[i], Identity: identity(i)}
	}
	refused := func(name string) regackNSRoleCase { return regackNSRoleCase{Name: name, Err: "unavailable"} }
	expected := []regackNSRoleCase{
		accepted("meta-self", 3), {Name: "meta-authority"}, accepted("meta-other", 3), refused("shard-self-not-meta"),
		accepted("shard1-other", 1), refused("shard-unknown"), {Name: "owning-shard1"}, refused("owning-shard1-other-database"),
		refused("owning-shard2-database1"), refused("owning-meta"), refused("meta-self-database1"),
	}
	for _, refusal := range regackNSRoleRefusals(&regackNSRoleFixture{t: t, observers: make([]*regackNSObserver, 4)}) {
		expected = append(expected, refused(refusal.name))
	}
	expected = append(expected, refused("release-absent"), accepted("meta-self-again", 3), refused("listener-closed"))
	require.Equal(t, expected, result.Cases)
	// Authorization alone never contacts an observer endpoint.
	require.Zero(t, result.Requests)
}

type regackNSReadCase struct {
	Name     string
	Err      string
	Hash     string
	Root     string
	Value    string
	Nonce    uint64
	Account  []string
	Data     []string
	Requests []string
}

func regackNSRead(name string, out nativeRegistrationAppliedSource, err error, o *regackNSObserver) regackNSReadCase {
	c := regackNSReadCase{Name: name, Err: regackNSErr(err), Hash: hex.EncodeToString(out.hash), Root: hex.EncodeToString(out.root),
		Value: hex.EncodeToString(out.value), Nonce: out.nonce, Requests: o.seen()}
	for _, item := range out.accountProof {
		c.Account = append(c.Account, hex.EncodeToString(item))
	}
	for _, item := range out.dataProof {
		c.Data = append(c.Data, hex.EncodeToString(item))
	}
	return c
}

var regackNSKey = []byte("synthetic-registration-key")

func regackNSReadRefusals() []struct {
	name  string
	limit int
	rest  func(r *regackNSREST)
} {
	two := uint32(2)
	return []struct {
		name  string
		limit int
		rest  func(r *regackNSREST)
	}{
		{name: "status-zero", rest: func(r *regackNSREST) { r.Height = 0 }},
		{name: "http-status", rest: func(r *regackNSREST) { r.HTTPStatus = http.StatusInternalServerError }},
		{name: "envelope-code", rest: func(r *regackNSREST) { r.Code = "internal_issue" }},
		{name: "envelope-error", rest: func(r *regackNSREST) { r.Error = "synthetic error" }},
		{name: "body-oversize", rest: func(r *regackNSREST) { r.Pad = 4096*4 + 4096 + 1 }},
		{name: "redirect", rest: func(r *regackNSREST) { r.Redirect = true }},
		{name: "final-read-refused", rest: func(r *regackNSREST) { r.FailPath = "/address/" }},
		{name: "final-ahead-of-height", rest: func(r *regackNSREST) { r.Nonce = 13; r.BlockNonce = 13 }},
		{name: "final-hash-not-hex", rest: func(r *regackNSREST) { r.Hash = "zz" }},
		{name: "block-nonce", rest: func(r *regackNSREST) { r.BlockNonce = 9 }},
		{name: "block-shard-absent", rest: func(r *regackNSREST) { r.Shard = nil }},
		{name: "block-shard-other", rest: func(r *regackNSREST) { r.Shard = &two }},
		{name: "block-chain", rest: func(r *regackNSREST) { r.Chain = "other-testnet" }},
		{name: "block-status", rest: func(r *regackNSREST) { r.Status = "reverted" }},
		{name: "block-hash", rest: func(r *regackNSREST) { r.BlockHash = regackNSSum([]byte("synthetic other header")) }},
		{name: "proof-read-refused", rest: func(r *regackNSREST) { r.FailPath = "/proof/" }},
		{name: "proof-data-root", rest: func(r *regackNSREST) { r.DataRoot = "abcd" }},
		{name: "proof-value-not-hex", rest: func(r *regackNSREST) { r.ProofValue = "zz" }},
		{name: "proof-value-differs", rest: func(r *regackNSREST) { r.ProofValue = hex.EncodeToString([]byte("synthetic other value")) }},
		{name: "proof-main-empty", rest: func(r *regackNSREST) { r.Main = nil }},
		{name: "proof-data-not-hex", rest: func(r *regackNSREST) { r.Data = []string{"zz"} }},
		{name: "proof-over-limit", limit: 40, rest: func(r *regackNSREST) {}},
		{name: "final-reread-differs", rest: func(r *regackNSREST) { r.SecondFinalNonce = 11 }},
		{name: "status-after-behind", rest: func(r *regackNSREST) { r.After = 9 }},
	}
}

func regackNSAcceptedPaths(key []byte, rest regackNSREST) []string {
	keyHex := hex.EncodeToString(key)
	final := "/address/" + registrationSystemAccount + "/key/" + keyHex + "?onFinalBlock=true"
	return []string{"/network/status", final, "/block/by-nonce/" + strconv.FormatUint(rest.Nonce, 10),
		"/proof/root-hash/" + rest.Root + "/address/" + registrationSystemAccount + "/key/" + keyHex, final, "/network/status"}
}

type regackNSReadResult struct {
	Cases []regackNSReadCase
}

func TestQualClaudeCovRegackNSReadCurrentRole(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		f := regackNSNewRoleFixture(t)
		source := &registrationLocalSource{database: f.databases[3]}
		ctx := context.Background()
		var result regackNSReadResult
		read := func(name string, shard uint32, observer int, limit int, rest regackNSREST) {
			f.observers[observer].reset(rest)
			out, err := source.readCurrentRole(ctx, shard, regackNSKey, limit)
			result.Cases = append(result.Cases, regackNSRead(name, out, err, f.observers[observer]))
		}
		read("shard1", 1, 1, 4096, regackNSAcceptedREST(1))
		read("meta", core.MetachainShardId, 3, 4096, regackNSAcceptedREST(core.MetachainShardId))
		f.observers[1].reset(regackNSAcceptedREST(1))
		out, err := source.readCurrent(ctx, 1, regackNSKey, 4096)
		result.Cases = append(result.Cases, regackNSRead("read-current-shard1", out, err, f.observers[1]))
		f.observers[3].reset(regackNSAcceptedREST(core.MetachainShardId))
		out, err = source.readCurrent(ctx, core.MetachainShardId, regackNSKey, 4096)
		result.Cases = append(result.Cases, regackNSRead("read-current-meta", out, err, f.observers[3]))
		for _, refusal := range regackNSReadRefusals() {
			rest := regackNSAcceptedREST(1)
			refusal.rest(&rest)
			limit := refusal.limit
			if limit == 0 {
				limit = 4096
			}
			read(refusal.name, 1, 1, limit, rest)
		}
		// The release changes while the block request is in flight: the
		// re-authorization after that request refuses the read.
		changed := regackNSAcceptedREST(1)
		changed.DuringBlock = func() { regackNSRemountRelease(t, false) }
		read("authority-changed-in-flight", 1, 1, 4096, changed)
		regackNSRemountRelease(t, true)
		// The release changes while the final status request is in flight:
		// only that request's own re-authorization can refuse the read.
		last := regackNSAcceptedREST(1)
		last.DuringLastStatus = func() { regackNSRemountRelease(t, false) }
		read("authority-changed-in-last-request", 1, 1, 4096, last)
		regackNSRemountRelease(t, true)
		regackNSRemountRelease(t, false)
		read("authority-refused", 1, 1, 4096, regackNSAcceptedREST(1))
		regackNSRemountRelease(t, true)
		read("shard1-again", 1, 1, 4096, regackNSAcceptedREST(1))
		regackNSEmit(result)
		return
	}
	var result regackNSReadResult
	regackNSSpawn(t, "./node", &result)
	accepted := func(name string, shard uint32) regackNSReadCase {
		rest := regackNSAcceptedREST(shard)
		return regackNSReadCase{Name: name, Hash: rest.Hash, Root: rest.Root, Value: rest.Value, Nonce: rest.Nonce,
			Account: rest.Main, Data: rest.Data, Requests: regackNSAcceptedPaths(regackNSKey, rest)}
	}
	paths := regackNSAcceptedPaths(regackNSKey, regackNSAcceptedREST(1))
	refused := func(name string, requests int) regackNSReadCase {
		return regackNSReadCase{Name: name, Err: "unavailable", Requests: paths[:requests]}
	}
	// readCurrent admits only the three source shards; the metachain role is
	// reachable only through readCurrentRole (readHeldTerminal).
	expected := []regackNSReadCase{accepted("shard1", 1), accepted("meta", core.MetachainShardId),
		accepted("read-current-shard1", 1), {Name: "read-current-meta", Err: "unavailable"}}
	// Requests made before each refusal; the refusing request is the last.
	made := map[string]int{
		"status-zero": 1, "http-status": 1, "envelope-code": 1, "envelope-error": 1, "body-oversize": 1, "redirect": 1,
		"final-read-refused": 2, "final-ahead-of-height": 2, "final-hash-not-hex": 2, "block-nonce": 3, "block-shard-absent": 3, "block-shard-other": 3,
		"block-chain": 3, "block-status": 3, "block-hash": 3, "proof-read-refused": 4, "proof-data-root": 4, "proof-value-not-hex": 4,
		"proof-value-differs": 4, "proof-main-empty": 4, "proof-data-not-hex": 4, "proof-over-limit": 4,
		"final-reread-differs": 5, "status-after-behind": 6,
	}
	for _, refusal := range regackNSReadRefusals() {
		c := refused(refusal.name, made[refusal.name])
		if refusal.name == "redirect" {
			// The client refuses the redirect target; only the original request is made.
			c.Requests = paths[:1]
		}
		expected = append(expected, c)
	}
	expected = append(expected, refused("authority-changed-in-flight", 3), refused("authority-changed-in-last-request", 6),
		refused("authority-refused", 0))
	expected[len(expected)-1].Requests = nil
	expected = append(expected, accepted("shard1-again", 1))
	require.Equal(t, expected, result.Cases)
}

// The same sealed synthetic role is read through real loopback HTTP. These
// controls distinguish a transport/body fault from malformed response bytes.
func TestY11RegackNSExactHTTPBranches(t *testing.T) {
	type result struct {
		Classes  []vm.DRWAErrorClass
		Requests [][]string
	}
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		f := regackNSNewRoleFixture(t)
		source := &registrationLocalSource{database: f.databases[1]}
		var got result
		for _, mode := range []string{"drop", "truncated", "malformed"} {
			rest := regackNSAcceptedREST(1)
			switch mode {
			case "drop":
				rest.DropConnection = true
			case "truncated":
				rest.TruncateBody = true
			case "malformed":
				rest.InvalidJSON = true
			}
			f.observers[1].reset(rest)
			_, err := source.readCurrentRole(context.Background(), 1, regackNSKey, 4096)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			if mode == "drop" {
				var transport *url.Error
				require.ErrorAs(t, err, &transport, "the refused request must fail in client.Do")
			}
			if mode == "truncated" {
				require.ErrorIs(t, err, io.ErrUnexpectedEOF, "the response body must fault in io.ReadAll")
			}
			got.Classes = append(got.Classes, vm.ClassOfDRWAError(err))
			got.Requests = append(got.Requests, f.observers[1].seen())
		}
		regackNSEmit(got)
		return
	}
	var got result
	regackNSSpawn(t, "./node", &got)
	// Coordinator ruling (Claude A, C22 round 2; engineering, not an owner
	// question): a failed exchange with a peer role (its connection or its
	// response body) is a refusal, not node-local. Node-local is only this
	// node's own storage, retention, cursor, budget or configuration
	// (vm/drwaErrorClass.go:13-16, DRWALocalRecordFault :87-90); a missing or
	// timed-out acknowledgement keeps activation denied (RWA_Architecture
	// v4.2.8 L10702, L368-370); the result is never public. The causes stay
	// in the chain (the url.Error and io.ErrUnexpectedEOF checks above).
	require.Equal(t, []vm.DRWAErrorClass{vm.DRWADeterministic, vm.DRWADeterministic, vm.DRWADeterministic}, got.Classes)
	for _, paths := range got.Requests {
		require.Equal(t, []string{"/network/status"}, paths)
	}
}

func TestY11RegackNSExactAuthorityReadFaults(t *testing.T) {
	type result struct{ Cases []string }
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		f := regackNSNewRoleFixture(t)
		source := &registrationLocalSource{database: f.databases[3]}
		var got result
		check := func(name string, run func() error) {
			err := run()
			require.ErrorIs(t, err, os.ErrNotExist)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			got.Cases = append(got.Cases, name)
		}
		regackNSUnbindRelease(t)
		check("release-open", func() error {
			_, err := source.authorizeRegistrationRole(core.MetachainShardId, true, false)
			return err
		})
		f.release = regackNSBindRelease(t, true)
		f.install(nil, nil)
		f.install(func(s *regackNSSpec) {
			s.admitted = func(a map[string]any) { a["path"] = regackNSRoot + "/missing-manifest" }
		}, nil)
		check("manifest-path", func() error {
			_, err := source.authorizeRegistrationRole(core.MetachainShardId, true, false)
			return err
		})
		f.install(nil, nil)
		seen := false
		check("manifest-second-read", func() error {
			_, err := source.authorizeRegistrationRoleRead(core.MetachainShardId, true, false, func(path string) ([]byte, error) {
				seen = true
				return os.ReadFile(regackNSRoot + "/missing-second-read")
			})
			return err
		})
		require.True(t, seen)
		f.install(func(s *regackNSSpec) {
			s.manifest = func(m map[string]any) { m["package_root"] = regackNSRoot + "/missing-package" }
		}, nil)
		check("package-root", func() error {
			_, err := source.authorizeRegistrationRole(core.MetachainShardId, true, false)
			return err
		})
		regackNSEmit(got)
		return
	}
	var got result
	regackNSSpawn(t, "./node", &got)
	require.Equal(t, []string{"release-open", "manifest-path", "manifest-second-read", "package-root"}, got.Cases)
}

type regackNSHeldResult struct {
	Cases []regackNSReadCase
}

func regackNSHeldReference(own uint32) RegistrationAckReferenceSnapshot {
	return RegistrationAckReferenceSnapshot{
		Consumer: []byte(regackNSSum([]byte("synthetic consumer")))[:32], Token: []byte("SYNTH-abcdef"),
		Effect: []byte(regackNSSum([]byte("synthetic effect")))[:32], Outcome: []byte(regackNSSum([]byte("synthetic outcome")))[:32],
		Leg: own, Shard: own,
	}
}

func TestQualClaudeCovRegackNSReadHeldTerminal(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		f := regackNSNewRoleFixture(t)
		owning := &registrationLocalSource{database: f.databases[1]}
		ctx := context.Background()
		var result regackNSHeldResult
		held := func(name string, source *registrationLocalSource, own uint32, ref RegistrationAckReferenceSnapshot, rest regackNSREST) {
			f.observers[3].reset(rest)
			out, err := source.readHeldTerminal(ctx, own, ref, 4096)
			result.Cases = append(result.Cases, regackNSRead(name, out, err, f.observers[3]))
		}
		ref := regackNSHeldReference(1)
		held("owning-shard1", owning, 1, ref, regackNSAcceptedREST(core.MetachainShardId))
		held("not-owning-database", &registrationLocalSource{database: f.databases[3]}, 1, ref, regackNSAcceptedREST(core.MetachainShardId))
		other := ref
		other.Leg = 2
		held("reference-leg-other", owning, 1, other, regackNSAcceptedREST(core.MetachainShardId))
		zero := regackNSAcceptedREST(core.MetachainShardId)
		zero.Height = 0
		held("meta-read-refused", owning, 1, ref, zero)
		// The owning grant changes while the metachain read is in flight.
		changed := regackNSAcceptedREST(core.MetachainShardId)
		changed.DuringBlock = func() {
			f.install(nil, func(name string, g *registrationLocalGrant) {
				if name == "observer1" {
					g.Subject.StartTicks++
				}
			})
		}
		held("owning-changed-in-flight", owning, 1, ref, changed)
		f.install(nil, nil)
		held("owning-shard1-again", owning, 1, ref, regackNSAcceptedREST(core.MetachainShardId))
		regackNSEmit(result)
		return
	}
	var result regackNSHeldResult
	regackNSSpawn(t, "./node", &result)
	ref := regackNSHeldReference(1)
	key := adminHistoryEntryKey(ref.Effect)
	rest := regackNSAcceptedREST(core.MetachainShardId)
	paths := regackNSAcceptedPaths(key, rest)
	accepted := func(name string) regackNSReadCase {
		return regackNSReadCase{Name: name, Hash: rest.Hash, Root: rest.Root, Value: rest.Value, Nonce: rest.Nonce,
			Account: rest.Main, Data: rest.Data, Requests: paths}
	}
	refused := func(name string, requests []string) regackNSReadCase {
		return regackNSReadCase{Name: name, Err: "unavailable", Requests: requests}
	}
	require.Equal(t, []regackNSReadCase{
		accepted("owning-shard1"),
		refused("not-owning-database", nil),
		refused("reference-leg-other", nil),
		refused("meta-read-refused", paths[:1]),
		refused("owning-changed-in-flight", paths),
		accepted("owning-shard1-again"),
	}, result.Cases)
}
