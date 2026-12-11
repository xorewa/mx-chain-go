package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

type w01PublicMember struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type w01PublicRole struct {
	ID   string   `json:"id"`
	CWD  string   `json:"cwd"`
	Argv []string `json:"argv"`
}

type w01PublicPackage struct {
	PackageRoot string                     `json:"package_root"`
	MemberCount int                        `json:"member_count"`
	Members     map[string]w01PublicMember `json:"members"`
	Roles       []w01PublicRole            `json:"roles"`
	Native      struct {
		SHA256 string `json:"sha256"`
	} `json:"native_package_identity"`
	Node struct {
		Commit string `json:"commit"`
		Tree   string `json:"tree"`
	} `json:"node"`
}

var w01Hex64 = regexp.MustCompile("^[0-9a-f]{64}$")
var w01RoleID = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")

func w01Digest(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

func w01CanonicalRegular(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && resolved == path
}

func w01VerifyPublicMember(path string, member w01PublicMember) bool {
	if !w01Hex64.MatchString(member.SHA256) || member.Bytes < 0 || !w01CanonicalRegular(path) {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, file)
	return err == nil && n == member.Bytes && hex.EncodeToString(hash.Sum(nil)) == member.SHA256
}

// The loader opens only these existing native public configuration inputs.
// The selected path must be an ordinary named member under node/config,
// including the generated validator/observer main-config variants.
func w01PublicConfigInputs(ctx *cli.Context, role w01PublicRole, pkg w01PublicPackage) (map[string]string, error) {
	flags := []struct {
		flag  string
		names []string
	}{
		{configurationFile.Name, []string{"config.toml", "config_validator.toml", "config_observer.toml"}},
		{configurationApiFile.Name, []string{"api.toml"}},
		{configurationEconomicsFile.Name, []string{"economics.toml"}},
		{configurationSystemSCFile.Name, []string{"systemSmartContractsConfig.toml"}},
		{configurationRatingsFile.Name, []string{"ratings.toml"}},
		{configurationPreferencesFile.Name, []string{"prefs.toml"}},
		{externalConfigFile.Name, []string{"external.toml"}},
		{p2pConfigurationFile.Name, []string{"p2p.toml"}},
		{fullArchiveP2PConfigurationFile.Name, []string{"fullArchiveP2P.toml"}},
		{epochConfigurationFile.Name, []string{"enableEpochs.toml"}},
		{roundConfigurationFile.Name, []string{"enableRounds.toml"}},
		{nodesFile.Name, []string{"nodesSetup.json"}},
	}
	result := make(map[string]string, len(flags))
	for _, entry := range flags {
		path := ctx.GlobalString(entry.flag)
		if !filepath.IsAbs(path) {
			path = filepath.Join(role.CWD, path)
		}
		path = filepath.Clean(path)
		rel, err := filepath.Rel(pkg.PackageRoot, path)
		if err != nil {
			return nil, fmt.Errorf("ordinary role public input unavailable")
		}
		allowed := false
		for _, name := range entry.names {
			if filepath.ToSlash(rel) == "node/config/"+name {
				allowed = true
			}
		}
		member, exists := pkg.Members[filepath.ToSlash(rel)]
		if !allowed || !exists || !w01VerifyPublicMember(path, member) {
			return nil, fmt.Errorf("ordinary role public input unavailable")
		}
		result[entry.flag] = member.SHA256
	}
	return result, nil
}

func w01GitValue(args ...string) (string, error) {
	out, err := exec.Command("git", args...).Output()
	if err != nil {
		return "", fmt.Errorf("ordinary probe source identity unavailable")
	}
	return strings.TrimSpace(string(out)), nil
}

func w01ExactProbeSource(pkg w01PublicPackage) error {
	commit, err := w01GitValue("rev-parse", "HEAD")
	if err != nil || commit != pkg.Node.Commit {
		return fmt.Errorf("ordinary probe selected source mismatch")
	}
	tree, err := w01GitValue("rev-parse", "HEAD^{tree}")
	if err != nil || tree != pkg.Node.Tree {
		return fmt.Errorf("ordinary probe selected source mismatch")
	}
	signature, err := w01GitValue("log", "-1", "--format=%G?")
	if err != nil || signature != "G" {
		return fmt.Errorf("ordinary probe selected source signature unavailable")
	}
	status, err := w01GitValue("status", "--porcelain", "--untracked-files=all")
	if err != nil {
		return err
	}
	// The two exact evidence-only helpers may be copied into a scratch
	// checkout of the selected source. No tracked changes are permitted.
	for _, line := range strings.Split(status, "\n") {
		if line == "" || line == "?? cmd/node/w01_generated_role_loader_test.go" ||
			line == "?? cmd/node/w01_ordinary_role_evidence_test.go" {
			continue
		}
		return fmt.Errorf("ordinary probe selected source is modified")
	}
	return nil
}

var (
	errW01ReceiptInput      = errors.New("exact public receipt required")
	errW01ReceiptDigest     = errors.New("public receipt digest mismatch")
	errW01InventoryIdentity = errors.New("source inventory receipt identity mismatch")
	errW01LoaderIdentity    = errors.New("generated loader receipt identity mismatch")
)

func w01ReadExactReceipt(path, expected string) ([]byte, error) {
	if !w01Hex64.MatchString(expected) || !w01CanonicalRegular(path) {
		return nil, errW01ReceiptInput
	}
	raw, err := os.ReadFile(path)
	if err != nil || w01Digest(raw) != expected {
		return nil, errW01ReceiptDigest
	}
	return raw, nil
}

// Match the existing w01_source_consumer_receipt.py tree serialization:
// sorted Git path/header map, compact JSON, ASCII escapes, no newline.
func w01GitInventoryIdentity() (string, int, error) {
	raw, err := exec.Command("git", "ls-tree", "--full-tree", "-r", "-z", "HEAD").Output()
	if err != nil {
		return "", 0, errW01InventoryIdentity
	}
	entries := make(map[string]string)
	for _, entry := range bytes.Split(raw, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		header, path, ok := bytes.Cut(entry, []byte{'\t'})
		if !ok || len(path) == 0 {
			return "", 0, errW01InventoryIdentity
		}
		entries[string(path)] = string(header)
	}
	if len(entries) == 0 {
		return "", 0, errW01InventoryIdentity
	}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(entries) != nil {
		return "", 0, errW01InventoryIdentity
	}
	var canonical strings.Builder
	for _, r := range strings.TrimSuffix(encoded.String(), "\n") {
		switch {
		case r < 0x7f:
			canonical.WriteRune(r)
		case r <= 0xffff:
			fmt.Fprintf(&canonical, "\\u%04x", r)
		default:
			high, low := utf16.EncodeRune(r)
			fmt.Fprintf(&canonical, "\\u%04x\\u%04x", high, low)
		}
	}
	return w01Digest([]byte(canonical.String())), len(entries), nil
}

// The existing independent public receiver reconciles the actual loader
// observations. This additional binding checks receipt provenance, not
// runtime consumption, qualification or authority.
func w01CheckSourceInventory(subject, tree string, count int, sourceRaw []byte) error {
	var source struct {
		Schema       string `json:"schema"`
		Subject      string `json:"subject"`
		TreeSHA256   string `json:"tree_identity_sha256"`
		TreeCount    int    `json:"tree_file_count"`
		GoListSHA256 string `json:"go_list_sha256"`
		Packages     map[string]struct {
			Inputs []string `json:"inputs"`
		} `json:"active_local_packages"`
	}
	if json.Unmarshal(sourceRaw, &source) != nil || source.Schema != "w01-static-source-consumer-v1" ||
		source.Subject != subject || source.TreeSHA256 != tree || source.TreeCount != count ||
		!w01Hex64.MatchString(source.GoListSHA256) ||
		len(source.Packages["github.com/multiversx/mx-chain-go/cmd/node"].Inputs) == 0 {
		return errW01InventoryIdentity
	}
	return nil
}

func w01CheckReceiptBindings(pkg w01PublicPackage, manifest, tree string, count int, sourceRaw, loaderRaw []byte) error {
	if err := w01CheckSourceInventory(pkg.Node.Commit, tree, count, sourceRaw); err != nil {
		return err
	}
	var loader struct {
		Schema         string            `json:"schema"`
		ManifestSHA256 string            `json:"manifest_sha256"`
		NativeSHA256   string            `json:"native_package_identity"`
		NodeCommit     string            `json:"node_commit"`
		NodeTree       string            `json:"node_tree"`
		Checks         []json.RawMessage `json:"checks"`
	}
	if json.Unmarshal(loaderRaw, &loader) != nil || loader.Schema != "drwa-public-loader-receipt-v1" ||
		loader.ManifestSHA256 != manifest || loader.NativeSHA256 != pkg.Native.SHA256 ||
		loader.NodeCommit != pkg.Node.Commit || loader.NodeTree != pkg.Node.Tree || len(loader.Checks) == 0 {
		return errW01LoaderIdentity
	}
	return nil
}

// TestQualSP219W01GeneratedRoleOfflineLoader receives only an explicitly
// authorized existing public package manifest. It never executes role argv,
// invokes startup binding, opens keys, starts a service, or claims runtime
// consumption. The actual native CLI parser and config loader are exercised
// with the existing role argv in a separate test action only.
func TestQualSP219W01GeneratedRoleOfflineLoader(t *testing.T) {
	manifestPath := os.Getenv("W01_PUBLIC_ROLE_MANIFEST")
	expected := os.Getenv("W01_PUBLIC_ROLE_MANIFEST_SHA256")
	sourcePath := os.Getenv("W01_SOURCE_CONSUMER_RECEIPT")
	sourceDigest := os.Getenv("W01_SOURCE_CONSUMER_RECEIPT_SHA256")
	loaderPath := os.Getenv("W01_INTEGRATED_LOADER_RECEIPT")
	loaderDigest := os.Getenv("W01_INTEGRATED_LOADER_RECEIPT_SHA256")
	if manifestPath == "" && expected == "" && sourcePath == "" && sourceDigest == "" &&
		loaderPath == "" && loaderDigest == "" {
		t.Skip("explicit existing public package receipt required")
	}
	require.True(t, w01Hex64.MatchString(expected) && w01CanonicalRegular(manifestPath), "exact public manifest required")
	raw, err := os.ReadFile(manifestPath)
	require.True(t, err == nil && w01Digest(raw) == expected, "public manifest digest mismatch")
	var pkg w01PublicPackage
	require.True(t, json.Unmarshal(raw, &pkg) == nil, "public manifest decoding failed")
	require.True(t, pkg.MemberCount == len(pkg.Members) && w01Hex64.MatchString(pkg.Native.SHA256), "public manifest identity incomplete")
	require.True(t, filepath.IsAbs(pkg.PackageRoot) && filepath.Clean(pkg.PackageRoot) == pkg.PackageRoot, "public package root unavailable")
	root, err := filepath.EvalSymlinks(pkg.PackageRoot)
	require.True(t, err == nil && root == pkg.PackageRoot, "public package root unavailable")
	require.NoError(t, w01ExactProbeSource(pkg))
	sourceRaw, err := w01ReadExactReceipt(sourcePath, sourceDigest)
	require.NoError(t, err)
	loaderRaw, err := w01ReadExactReceipt(loaderPath, loaderDigest)
	require.NoError(t, err)
	treeDigest, treeCount, err := w01GitInventoryIdentity()
	require.NoError(t, err)
	require.NoError(t, w01CheckReceiptBindings(pkg, expected, treeDigest, treeCount, sourceRaw, loaderRaw))
	t.Logf("W01_RECEIPT_BINDING source_inventory_sha256=%s integrated_loader_sha256=%s", sourceDigest, loaderDigest)
	probeFile, err := os.ReadFile("w01_generated_role_loader_test.go")
	require.True(t, err == nil, "ordinary probe source unavailable")
	projectionFile, err := os.ReadFile("w01_ordinary_role_evidence_test.go")
	require.True(t, err == nil, "ordinary projection source unavailable")
	originalCWD, err := os.Getwd()
	require.True(t, err == nil, "ordinary probe current directory unavailable")
	defer func() { require.True(t, os.Chdir(originalCWD) == nil, "ordinary probe directory restoration failed") }()
	require.NotEmpty(t, pkg.Roles)
	seen := make(map[string]bool, len(pkg.Roles))
	for _, role := range pkg.Roles {
		require.True(t, w01RoleID.MatchString(role.ID) && !seen[role.ID], "public role identity invalid")
		seen[role.ID] = true
		t.Run(role.ID, func(t *testing.T) {
			require.True(t, role.CWD == filepath.Join(pkg.PackageRoot, "node"), "public role directory mismatch")
			require.True(t, len(role.Argv) >= 4 && role.Argv[0] == "nice" && role.Argv[3] == "./node", "public role command shape unavailable")
			require.True(t, os.Chdir(role.CWD) == nil, "public role directory unavailable")
			app := cli.NewApp()
			app.Writer = io.Discard
			app.ErrWriter = io.Discard
			app.Flags = getFlags()
			invocations := 0
			app.Action = func(ctx *cli.Context) error {
				invocations++
				// Only the existing ordinary original role modes are in
				// scope. No import/recovery execution is interpreted here.
				mode := ctx.GlobalString(operationMode.Name)
				require.True(t, mode == "" || mode == "db-lookup-extension", "ordinary role mode unavailable")
				require.True(t, ctx.GlobalString(importDbDirectory.Name) == "", "ordinary role mode unavailable")
				before, err := w01PublicConfigInputs(ctx, role, pkg)
				require.NoError(t, err)
				log := &testscommon.LoggerStub{}
				cfg, err := readConfigs(ctx, log, ctx.GlobalString(drwaStartupRecord.Name) != "")
				require.True(t, err == nil, "ordinary native loader failed")
				err = overridableConfig.OverrideConfigValues(cfg.PreferencesConfig.Preferences.OverridableConfigTomlValues, cfg)
				require.True(t, err == nil, "ordinary native override failed")
				err = applyFlags(ctx, cfg, getFlagsConfig(ctx, log), log)
				require.True(t, err == nil, "ordinary native flag application failed")
				ordinary, err := w01OrdinaryRoleEvidence(cfg)
				require.NoError(t, err)
				after, err := w01PublicConfigInputs(ctx, role, pkg)
				require.NoError(t, err)
				require.Equal(t, before, after)
				publicMembers, err := json.Marshal(before)
				require.NoError(t, err)
				t.Logf("W01_ORDINARY_ROLE=%s manifest_sha256=%s native_identity=%s source_commit=%s source_tree=%s probe_sha256=%s projection_sha256=%s public_config_members_sha256=%s main_sha256=%s epoch_sha256=%s %s",
					role.ID, expected, pkg.Native.SHA256, pkg.Node.Commit, pkg.Node.Tree,
					w01Digest(probeFile), w01Digest(projectionFile), w01Digest(publicMembers),
					before[configurationFile.Name], before[epochConfigurationFile.Name], ordinary)
				return nil
			}
			// Parse only the node's existing flags. The actual node
			// program and the outer command are never executed.
			require.True(t, app.Run(role.Argv[3:]) == nil, "ordinary native role CLI failed")
			require.Equal(t, 1, invocations)
		})
	}
	require.True(t, os.Chdir(originalCWD) == nil, "ordinary probe directory restoration failed")
	after, err := os.ReadFile(manifestPath)
	require.True(t, err == nil && w01Digest(after) == expected, "public manifest changed")
	sourceAfter, err := w01ReadExactReceipt(sourcePath, sourceDigest)
	require.NoError(t, err)
	require.Equal(t, sourceRaw, sourceAfter)
	loaderAfter, err := w01ReadExactReceipt(loaderPath, loaderDigest)
	require.NoError(t, err)
	require.Equal(t, loaderRaw, loaderAfter)
	require.NoError(t, w01ExactProbeSource(pkg))
}
