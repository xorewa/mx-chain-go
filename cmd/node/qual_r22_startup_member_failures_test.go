package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// Detached public member loading must report unavailable files and unusable
// configured bounds without furnishing candidate data or a registry.
func TestQualR22StartupPublicMemberReadFailures(t *testing.T) {
	bounds := drwa.M8PublicCatalogueConstructionBounds{
		M8PublicRegistryBounds: drwa.M8PublicRegistryBounds{
			M8StaticPublicBounds: drwa.M8StaticPublicBounds{
				RegistryBytes: 256, CatalogueBytes: 256, Schemas: 2, FieldsPerSchema: 2,
				EnumMembers: 2, CommitmentProfiles: 2, ReferenceProfiles: 2, CompatibilityEdges: 2,
				Constructions: 2, Codecs: 2, CatalogueRules: 2, SymbolsPerEntry: 2, IDBytes: 64, DescriptorBytes: 256, SymbolBytes: 64,
			},
			DescriptorDepth: 2, DescriptorGraphNodes: 2,
		},
		ParametersPerRule: 2, ParameterValueBytes: 64,
	}
	for _, reason := range []string{
		"missing profile", "missing release", "missing registry", "missing catalogue",
		"registry size exceeds ceiling", "missing public declarations", "missing reference size",
		"extra descriptive field", "non-integer reference size", "different profile reference",
		"unconfigured format bounds", "missing format field", "zero format bound",
		"unconfigured catalogue bounds", "zero parameter bound", "undecodable descriptor members",
	} {
		t.Run(reason, func(t *testing.T) {
			root := t.TempDir()
			write := func(name string, raw []byte) drwaStartupMember {
				t.Helper()
				path := filepath.Join(root, name)
				require.NoError(t, os.WriteFile(path, raw, 0600))
				digest := sha256.Sum256(raw)
				return drwaStartupMember{Path: path, SHA256: hex.EncodeToString(digest[:]), Bytes: int64(len(raw))}
			}
			r, c := write("registry", []byte("unavailable descriptor format")), write("catalogue", []byte("unavailable catalogue format"))
			ref := func(x drwaStartupMember) map[string]any { return map[string]any{"sha256": x.SHA256, "bytes": x.Bytes} }
			limits := map[string]int{
				"schema_registry_bytes": 256, "normative_catalogue_bytes": 256,
				"catalog_constructions": 2, "catalog_codecs": 2, "catalog_rules": 2, "catalog_symbols_per_entry": 2,
				"registry_schemas": 2, "fields_per_schema": 2, "commitment_profiles": 2, "reference_profiles": 2,
				"compatibility_edges": 2, "descriptor_depth": 2, "descriptor_graph_nodes": 2,
				"id_bytes": 64, "field_descriptor_bytes": 256, "symbol_bytes": 64,
				"catalog_parameters_per_rule": 2, "parameter_value_bytes": 64,
			}
			regRef := ref(r)
			profile := map[string]any{"public_schema_registry": regRef, "m8_normative_catalogue": ref(c), "m8_format_limits": limits}
			switch reason {
			case "registry size exceeds ceiling":
				r.Bytes = 257
			case "missing public declarations":
				delete(profile, "m8_normative_catalogue")
			case "missing reference size":
				delete(regRef, "bytes")
			case "extra descriptive field":
				regRef["description"] = "fixture"
			case "non-integer reference size":
				regRef["bytes"] = "not a number"
			case "unconfigured format bounds":
				delete(profile, "m8_format_limits")
			case "missing format field":
				delete(limits, "registry_schemas")
			case "zero format bound":
				limits["registry_schemas"] = 0
			case "unconfigured catalogue bounds":
				delete(limits, "parameter_value_bytes")
			case "zero parameter bound":
				limits["parameter_value_bytes"] = 0
			}
			raw, err := json.Marshal(profile)
			require.NoError(t, err)
			p := write("profile", raw)
			releaseRef := p.SHA256
			if reason == "different profile reference" {
				releaseRef = "absent"
			}
			raw, err = json.Marshal(map[string]string{"profile_sha256": releaseRef})
			require.NoError(t, err)
			l := write("release", raw)
			switch reason {
			case "missing profile":
				require.NoError(t, os.Remove(p.Path))
			case "missing release":
				require.NoError(t, os.Remove(l.Path))
			case "missing registry":
				require.NoError(t, os.Remove(r.Path))
			case "missing catalogue":
				require.NoError(t, os.Remove(c.Path))
			}
			record := drwaStartupRecordInput{Profile: p, Release: l}
			candidate, err := readDRWAStartupPublicDataCandidate(record, r, c, bounds.M8StaticPublicBounds)
			require.Error(t, err)
			require.Empty(t, candidate.Data)
			candidate, reg, err := readDRWAStartupPublicRegistryCandidate(record, r, c, bounds.M8PublicRegistryBounds)
			require.Error(t, err)
			require.Nil(t, reg)
			require.Empty(t, candidate.Data)
			candidate, decl, err := readDRWAStartupPublicCatalogueCandidate(record, r, c, bounds)
			require.Error(t, err)
			require.Empty(t, decl)
			require.Empty(t, candidate.Data)
		})
	}
}

func TestQualR22StartupReleaseBinaryUnavailable(t *testing.T) {
	for _, raw := range []string{
		`{}`,
		`{"profile_sha256":"fixture","binary_members":{}}`,
		`{"profile_sha256":"fixture","binary_members":{"node":{}}}`,
		`{"profile_sha256":"fixture","binary_members":{"node":{"binary_sha256":"absent","bytes":0}}}`,
		`{"profile_sha256":"fixture","binary_members":{"node":{"binary_sha256":"absent","bytes":1}}}`,
	} {
		t.Run(raw, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "release.json")
			require.NoError(t, os.WriteFile(path, []byte(raw), 0600))
			digest := sha256.Sum256([]byte(raw))
			pin := drwaStartupMember{Path: path, Bytes: int64(len(raw)), SHA256: hex.EncodeToString(digest[:])}
			binary, err := readDRWAStartupReleaseBinary(pin)
			require.ErrorIs(t, err, errDRWAStartupRecord)
			require.Equal(t, config.DRWAStartupReleaseBinary{}, binary)
		})
	}
}

func TestQualR22StartupConfigurationReportsMissingSelectedRelease(t *testing.T) {
	root := t.TempDir()
	raw := []byte("[GeneralSettings]\nChainID = 'fixture'\n")
	path := filepath.Join(root, "main.toml")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	digest := sha256.Sum256(raw)
	role := drwaStartupRole{MainConfig: drwaStartupMember{Path: path, Bytes: int64(len(raw)), SHA256: hex.EncodeToString(digest[:])}}
	record := drwaStartupRecordInput{Release: drwaStartupMember{Path: filepath.Join(root, "missing-release.json"), Bytes: 1, SHA256: hex.EncodeToString(digest[:])}}
	cfg, err := startupConfiguration(&record, &role)
	require.ErrorIs(t, err, errDRWAStartupRecord)
	require.Nil(t, cfg)
}
