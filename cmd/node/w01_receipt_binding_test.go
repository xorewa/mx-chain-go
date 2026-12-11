package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// These fixtures exercise receipt identity only. They are not generated
// loader, authority, configuration or runtime observations.
func TestQualSP219W01ReceiptBinding(t *testing.T) {
	var pkg w01PublicPackage
	pkg.Node.Commit = strings.Repeat("a", 40)
	pkg.Node.Tree = strings.Repeat("b", 40)
	pkg.Native.SHA256 = strings.Repeat("c", 64)
	manifest := strings.Repeat("d", 64)
	tree := strings.Repeat("e", 64)
	inventory := map[string]any{
		"schema": "w01-static-source-consumer-v1", "subject": pkg.Node.Commit,
		"tree_identity_sha256": tree, "tree_file_count": 3, "go_list_sha256": strings.Repeat("f", 64),
		"active_local_packages": map[string]any{"github.com/multiversx/mx-chain-go/cmd/node": map[string]any{"inputs": []string{"cmd/node/main.go"}}},
	}
	loader := map[string]any{
		"schema": "drwa-public-loader-receipt-v1", "manifest_sha256": manifest,
		"native_package_identity": pkg.Native.SHA256, "node_commit": pkg.Node.Commit, "node_tree": pkg.Node.Tree,
		"checks": []any{map[string]any{"test_fixture": true}},
	}
	encode := func(v map[string]any) []byte {
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	require.NoError(t, w01CheckReceiptBindings(pkg, manifest, tree, 3, encode(inventory), encode(loader)))

	for _, tc := range []struct {
		name    string
		receipt map[string]any
		field   string
		value   any
		want    error
	}{
		{"source subject", inventory, "subject", strings.Repeat("0", 40), errW01InventoryIdentity},
		{"source tree", inventory, "tree_identity_sha256", strings.Repeat("0", 64), errW01InventoryIdentity},
		{"source count", inventory, "tree_file_count", 2, errW01InventoryIdentity},
		{"source graph digest", inventory, "go_list_sha256", "", errW01InventoryIdentity},
		{"source graph", inventory, "active_local_packages", nil, errW01InventoryIdentity},
		{"source schema", inventory, "schema", "old", errW01InventoryIdentity},
		{"loader manifest", loader, "manifest_sha256", strings.Repeat("0", 64), errW01LoaderIdentity},
		{"loader subject", loader, "node_commit", strings.Repeat("0", 40), errW01LoaderIdentity},
		{"loader tree", loader, "node_tree", strings.Repeat("0", 40), errW01LoaderIdentity},
		{"loader native", loader, "native_package_identity", strings.Repeat("0", 64), errW01LoaderIdentity},
		{"loader checks", loader, "checks", nil, errW01LoaderIdentity},
		{"loader schema", loader, "schema", "old", errW01LoaderIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := tc.receipt[tc.field]
			tc.receipt[tc.field] = tc.value
			defer func() { tc.receipt[tc.field] = old }()
			require.ErrorIs(t, w01CheckReceiptBindings(pkg, manifest, tree, 3, encode(inventory), encode(loader)), tc.want)
		})
	}
	require.ErrorIs(t, w01CheckReceiptBindings(pkg, manifest, tree, 3, nil, encode(loader)), errW01InventoryIdentity)
	require.ErrorIs(t, w01CheckReceiptBindings(pkg, manifest, tree, 3, encode(inventory), nil), errW01LoaderIdentity)
}

func TestQualSP219W01ExactReceiptBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipt.json")
	raw := []byte(`{"subject":"test fixture"}`)
	require.NoError(t, os.WriteFile(path, raw, 0600))
	digest := w01Digest(raw)
	got, err := w01ReadExactReceipt(path, digest)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	require.NoError(t, os.WriteFile(path, []byte(`{"subject":"different fixture"}`), 0600))
	got, err = w01ReadExactReceipt(path, digest)
	require.ErrorIs(t, err, errW01ReceiptDigest)
	require.Nil(t, got)
	got, err = w01ReadExactReceipt(path, "")
	require.ErrorIs(t, err, errW01ReceiptInput)
	require.Nil(t, got)
}

// The optional independently generated exact-source receipt can also be
// checked without running any loader or opening a generated package.
func TestQualSP219W01ExactSourceInventory(t *testing.T) {
	path := os.Getenv("W01_SOURCE_CONSUMER_RECEIPT")
	expected := os.Getenv("W01_SOURCE_CONSUMER_RECEIPT_SHA256")
	if path == "" && expected == "" {
		t.Skip("explicit exact source inventory receipt required")
	}
	raw, err := w01ReadExactReceipt(path, expected)
	require.NoError(t, err)
	commit, err := w01GitValue("rev-parse", "HEAD")
	require.NoError(t, err)
	tree, err := w01GitValue("rev-parse", "HEAD^{tree}")
	require.NoError(t, err)
	var pkg w01PublicPackage
	pkg.Node.Commit, pkg.Node.Tree = commit, tree
	require.NoError(t, w01ExactProbeSource(pkg))
	digest, count, err := w01GitInventoryIdentity()
	require.NoError(t, err)
	require.NoError(t, w01CheckSourceInventory(commit, digest, count, raw))
}
