package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

func TestQualR50SP264PinnedStartupParams(t *testing.T) {
	// TEST ONLY profile member. The immutable parameter belongs to the exact
	// profile pin already bound by the release; no unpinned file is consumed.
	record := f1ClassProfileRecord(t, f1ProfilePrefix+`, "params":{"min_timelock":{"RECOVER_PROGRAM_OPERATIONAL_AUTHORITY":60000}}}`)
	minimum, params, err := readDRWAStartupMinimum(record)
	require.NoError(t, err)
	require.True(t, params.MatchesProfileDigest(minimum.ProfileDigest))
	value, ok := params.MinTimelockMS("RECOVER_PROGRAM_OPERATIONAL_AUTHORITY")
	require.True(t, ok)
	require.Equal(t, uint64(60000), value)
	// Native context copying (including continuation) retains the same immutable
	// separate params data and cloned startup minimum.
	cfg := config.Configs{DRWAInitialProgrammeStartup: &config.DRWAInitialProgrammeStartup{Minimum: minimum}, FlagsConfig: &config.ContextFlagsConfig{DRWAStartupProfileParams: params}}
	clone := cfg
	clone.DRWAInitialProgrammeStartup = cfg.DRWAInitialProgrammeStartup.Clone()
	require.True(t, clone.FlagsConfig.DRWAStartupProfileParams.MatchesProfileDigest(clone.DRWAInitialProgrammeStartup.Minimum.ProfileDigest))
	value, ok = clone.FlagsConfig.DRWAStartupProfileParams.MinTimelockMS("RECOVER_PROGRAM_OPERATIONAL_AUTHORITY")
	require.True(t, ok)
	require.Equal(t, uint64(60000), value)
}

func TestQualR50SP264PinnedStartupParamsUnavailable(t *testing.T) {
	record := f1ClassProfileRecord(t, f1ProfilePrefix+`, "params":{"min_timelock":{"TEST":null}}}`)
	minimum, params, err := readDRWAStartupMinimum(record)
	require.ErrorIs(t, err, errDRWAStartupRecord)
	require.Equal(t, config.DRWAMinimumGenesis{}, minimum)
	require.Nil(t, params)
	record = f1ClassProfileRecord(t, f1ProfilePrefix+`}`)
	minimum, params, err = readDRWAStartupMinimum(record)
	require.NoError(t, err)
	require.Nil(t, params, "legacy startup does not synthesize a params selection")
}

// TEST ONLY startup binding data. The separately carried immutable params
// are derived from the same pinned member as the locked minimum, not a flag.
func TestQualR50SP264SealedStartupParamsTransport(t *testing.T) {
	dir := t.TempDir()
	member := func(name, body string) drwaStartupMember {
		t.Helper()
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(body), 0600))
		return drwaStartupMember{Path: path, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(body))), Bytes: int64(len(body))}
	}
	const chain = "qualification"
	epoch := uint32(3)
	nodes := member("nodes.json", `{"startTime":2}`)
	main := member("config.toml", "[GeneralSettings]\n")
	overlay := member("drwa.toml", "[GeneralSettings]\n")
	profile := member("profile.json", f1ProfilePrefix+`, "params":{"min_timelock":{"TEST":5}}}`)
	release := member("release.json", `{"profile_sha256":"`+profile.SHA256+`"}`)
	record := drwaStartupRecordInput{
		Mode: "persisted", ChainID: chain, GenesisEpoch: &epoch,
		Nodes: nodes, Overlay: overlay, Profile: profile, Release: release,
		Roles:                []drwaStartupRole{{WorkingDirectory: dir, OriginalDatabasePath: filepath.Join(dir, "db", chain), MainConfig: main}},
		MinimumMaxEverTokens: 64, MinimumRegistryProofBytes: 1048576,
		Limits: config.DRWAInitialProgrammeLimits{Files: 5, FileBytes: 64, AggregateBytes: 320, RecordBytes: 64, FieldBytes: 16, RoleBytes: 8, Members: 5, Records: 5, RetainedBytes: 320, NewRecordsPerEpoch: 5, AdmissionRole: []byte("admit"), IndependentRole: []byte("review")},
	}
	cfg := &config.Configs{
		GeneralConfig: &config.Config{}, FlagsConfig: &config.ContextFlagsConfig{WorkingDir: dir, DbDir: dir},
		ConfigurationPathsHolder: &config.ConfigurationPathsHolder{MainConfig: main.Path, Nodes: nodes.Path, DRWA: overlay.Path},
		NodesConfig:              &config.NodesConfig{StartTime: 2},
	}
	cfg.GeneralConfig.GeneralSettings.ChainID = chain
	cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity = &config.DRWADeploymentIdentityConfig{}
	cfg.GeneralConfig.EpochStartConfig.GenesisEpoch = epoch
	bad := record
	bad.Limits.RetainedBytes = 0
	require.ErrorIs(t, bindDRWAStartupRecord(cfg, &bad), config.ErrDRWAInitialProgrammeLimits)
	require.Nil(t, cfg.FlagsConfig.DRWAStartupProfileParams)
	require.Nil(t, cfg.DRWAInitialProgrammeStartup)
	require.NoError(t, bindDRWAStartupRecord(cfg, &record))
	params := cfg.FlagsConfig.DRWAStartupProfileParams
	require.NotNil(t, params)
	require.True(t, params.MatchesProfileDigest(cfg.DRWAInitialProgrammeStartup.Minimum.ProfileDigest))
	value, ok := params.MinTimelockMS("TEST")
	require.True(t, ok)
	require.Equal(t, uint64(5), value)
	// No configured startup record means no separately supplied profile data.
	ordinary := &config.Configs{FlagsConfig: &config.ContextFlagsConfig{DRWAStartupProfileParams: params}}
	require.ErrorIs(t, bindDRWAStartupRecord(ordinary, nil), errDRWAOriginalProvenance)
	require.Nil(t, ordinary.DRWAInitialProgrammeStartup)
}
