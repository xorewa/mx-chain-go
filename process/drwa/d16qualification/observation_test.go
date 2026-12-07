package d16qualification

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

func fixtureBinding(t *testing.T, role string) Binding {
	t.Helper()
	record, main, binary := [32]byte{1}, [32]byte{2}, config.DRWAStartupReleaseBinary{Digest: [32]byte{3}, Bytes: 7}
	startup := &config.DRWAInitialProgrammeStartup{
		RecordDigest: record, ReleaseBinary: binary,
		SelectedConfiguration: &config.DRWAStartupConfiguration{
			RecordDigest: record, MainConfigDigest: main, ReleaseBinary: binary,
		},
	}
	binding, ok := NativeBinding(startup, "/ordinary-fixture/"+role)
	require.True(t, ok)
	require.Equal(t, role, binding.Role)
	require.Equal(t, hex.EncodeToString(record[:]), binding.StartupRecordSHA256)
	require.Equal(t, hex.EncodeToString(main[:]), binding.MainConfigSHA256)
	require.Equal(t, hex.EncodeToString(binary.Digest[:]), binding.ReleaseBinarySHA256)
	return binding
}

func TestQualD16OrdinaryEvidenceRepresentation(t *testing.T) {
	binding := fixtureBinding(t, "validator11")
	at := time.UnixMilli(1720000000000)
	hash, root := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	original := OriginalStore(binding, at, 0)
	pre := PreGenesis(binding, at, nil, 0)
	canonical := CanonicalGenesis(binding, at, hash, root)
	post := PostStartup(binding, at, ChainTuple{Nonce: 3, Hash: hash, Root: root}, ChainTuple{Nonce: 4, Hash: root, Root: hash})
	pending := PostStartup(binding, at, ChainTuple{}, ChainTuple{Nonce: 0, Hash: hash, Root: root}) // final tuple not initialized yet

	require.Equal(t, uint64(0), *original.OriginalEntries.Count)
	require.False(t, *original.OriginalEntries.Present)
	require.Equal(t, "observed", original.OriginalEntries.Availability)
	require.Equal(t, "native_empty", pre.AccountRoot.Encoding)
	require.Equal(t, "", *pre.AccountRoot.Hex)
	require.Equal(t, uint64(0), *pre.AccountJournal.Count)
	require.Equal(t, hex.EncodeToString(hash), *canonical.CanonicalGenesis.Hex)
	require.Equal(t, hex.EncodeToString(root), *canonical.CanonicalMetaRoot.Hex)
	require.Equal(t, uint64(3), *post.FinalBlockNonce)
	require.Equal(t, hex.EncodeToString(hash), *post.FinalBlockHash.Hex)
	require.Equal(t, hex.EncodeToString(root), *post.FinalBlockRoot.Hex)
	require.Equal(t, "native_final_block_info", post.FinalBlockBasis)
	require.Equal(t, uint64(4), *post.LastExecutedNonce)
	require.Equal(t, hex.EncodeToString(hash), *post.LastExecutedRoot.Hex)
	require.Equal(t, "native_last_executed_block_info", post.LastExecutedBasis)
	require.Nil(t, pending.FinalBlockNonce)
	require.Nil(t, pending.FinalBlockRoot.Hex)
	require.Equal(t, "unavailable", pending.FinalBlockRoot.Encoding)
	require.Equal(t, uint64(0), *pending.LastExecutedNonce)
	require.Equal(t, hex.EncodeToString(root), *pending.LastExecutedRoot.Hex)

	for _, observation := range []Observation{original, pre, canonical, post, pending} {
		var out bytes.Buffer
		require.NoError(t, Write(&out, observation))
		require.True(t, strings.HasPrefix(out.String(), Prefix))
		require.NotContains(t, out.String(), "/ordinary-fixture/")
		var decoded struct {
			Schema         string           `json:"schema"`
			ObservedUnixMS int64            `json:"observed_unix_ms"`
			Classes        map[string]Count `json:"classes"`
		}
		require.NoError(t, json.Unmarshal(bytes.TrimSpace(out.Bytes()[len(Prefix):]), &decoded))
		require.Equal(t, Schema, decoded.Schema)
		require.Equal(t, at.UnixMilli(), decoded.ObservedUnixMS)
		require.Len(t, decoded.Classes, 10)
		for _, value := range decoded.Classes {
			require.Nil(t, value.Count)
			require.Nil(t, value.Present)
			require.Equal(t, "unavailable", value.Availability)
			require.NotEmpty(t, value.Reason)
		}
	}
}

func TestQualD16OrdinaryManifestBinding(t *testing.T) {
	for _, role := range []string{"validator0", "observer1"} {
		binding := fixtureBinding(t, role)
		native := strings.Repeat("a", 64)
		node, tree, deploy := strings.Repeat("b", 40), strings.Repeat("c", 40), strings.Repeat("d", 40)
		main := "node/config/config_validator.toml"
		if strings.HasPrefix(role, "observer") {
			main = "node/config/config_observer.toml"
		}
		manifest := map[string]interface{}{
			"schema":                  "f3-sealed-localnet-manifest-v1",
			"node":                    map[string]string{"commit": node, "tree": tree},
			"native_package_identity": map[string]string{"sha256": native},
			"frozen_operator":         map[string]string{"canonical_deploy_commit": deploy},
			"members": map[string]manifestMember{
				"node/config/drwa-startup-record.json": {SHA256: binding.StartupRecordSHA256, Bytes: 3},
				"node/node":                            {SHA256: binding.ReleaseBinarySHA256, Bytes: 7},
				main:                                   {SHA256: binding.MainConfigSHA256, Bytes: 5},
			},
			"roles": []map[string]string{{"id": role}},
		}
		raw, err := json.Marshal(manifest)
		require.NoError(t, err)
		digest := sha256.Sum256(raw)
		manifestHash := hex.EncodeToString(digest[:])
		observation := OriginalStore(binding, time.UnixMilli(1720000000000), 0)
		bound, err := BindManifest(raw, manifestHash, native, observation)
		require.NoError(t, err)
		require.Equal(t, manifestHash, bound.ManifestSHA256)
		require.Equal(t, native, bound.NativePackageSHA256)
		require.Equal(t, node, bound.NodeCommit)
		require.Equal(t, tree, bound.NodeTree)
		require.Equal(t, deploy, bound.DeployCommit)
		require.Equal(t, observation, bound.Observation)

		// A detached native line is not a package on its own. During
		// ordinary publication, the role roster and member list may
		// become available independently; absence remains an error.
		missing, err := BindManifest(nil, manifestHash, native, observation)
		require.Error(t, err)
		require.Empty(t, missing)
		for _, part := range []string{"roles", "members"} {
			draft := make(map[string]interface{}, len(manifest))
			for k, v := range manifest {
				if k != part {
					draft[k] = v
				}
			}
			rawDraft, err := json.Marshal(draft)
			require.NoError(t, err)
			digest := sha256.Sum256(rawDraft)
			report, err := BindManifest(rawDraft, hex.EncodeToString(digest[:]), native, observation)
			require.Error(t, err)
			require.Empty(t, report)
		}
		again, err := BindManifest(raw, manifestHash, native, observation)
		require.NoError(t, err)
		require.Equal(t, bound, again)
	}
}
