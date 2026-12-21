package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
)

func TestQualSP259PinnedPredecessorConfiguration(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) drwaStartupMember {
		t.Helper()
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, data, 0600))
		return drwaStartupMember{Path: path, SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Bytes: int64(len(data))}
	}
	const chain = "qualification"
	var epoch uint32 = 3
	programme := config.DRWAInitialProgrammeInput{Path: filepath.Join(dir, "programme"), SHA256: fmt.Sprintf("%064x", 1)}
	base := []byte("[GeneralSettings]\nChainID = 'qualification'\n[[HardforkRoundExclusions]]\nStartRound=10\nEndRound=20\n")
	originalMain := write("original.toml", append(append([]byte(nil), base...), []byte(fmt.Sprintf("\n[[GeneralSettings.DRWAInitialProgrammeInputs]]\nPath=%q\nSHA256=%q\n", programme.Path, programme.SHA256))...))
	persistedMain := write("persisted.toml", base)
	otherMain := write("different.toml", []byte("[GeneralSettings]\nChainID='different'\n"))
	badMain := write("invalid.toml", []byte("[invalid"))
	role := drwaStartupRole{WorkingDirectory: dir, OriginalDatabasePath: filepath.Join(dir, "db", chain), MainConfig: originalMain}
	nodes := write("nodes.json", []byte(`{"startTime":2}`))
	overlay := write("overlay.toml", []byte("[GeneralSettings]\n"))
	profile := write("profile.json", []byte(`{"max_ever_regulated_tokens":64,"registry_proof_bytes":1048576}`))
	release := write("release.json", []byte(`{"profile_sha256":"`+profile.SHA256+`"}`))
	limits := config.DRWAInitialProgrammeLimits{Files: 5, FileBytes: 64, AggregateBytes: 320, RecordBytes: 64, FieldBytes: 16, RoleBytes: 8, Members: 5, Records: 5, RetainedBytes: 320, NewRecordsPerEpoch: 5, AdmissionRole: []byte("admit"), IndependentRole: []byte("review")}
	original := drwaStartupRecordInput{Mode: "original", ChainID: chain, GenesisEpoch: &epoch, Roles: []drwaStartupRole{role}, Programmes: []config.DRWAInitialProgrammeInput{programme}, OriginalReleaseWaitMilliseconds: 1, OriginalReleaseMaxBytes: 64, Nodes: nodes, Overlay: overlay, Profile: profile, Release: release, MinimumMaxEverTokens: 64, MinimumRegistryProofBytes: 1048576, Limits: limits}
	makeRecord := func(name string, rec drwaStartupRecordInput) drwaStartupMember {
		t.Helper()
		raw, err := toml.Marshal(rec)
		require.NoError(t, err)
		return write(name, raw)
	}
	prior := makeRecord("original-record.toml", original)
	current := original
	current.Mode, current.Predecessor, current.Programmes = "persisted", prior, nil
	current.OriginalReleaseWaitMilliseconds, current.OriginalReleaseMaxBytes = 0, 0
	current.Roles = []drwaStartupRole{{WorkingDirectory: dir, OriginalDatabasePath: role.OriginalDatabasePath, MainConfig: persistedMain, Provenance: write("synthetic-provenance.v1", x42StartupCapture(t))}}
	member := makeRecord("persisted-record.toml", current)
	parsedCurrent, err := readDRWAStartupRecord(fmt.Sprintf("%s:%d:%s", member.SHA256, member.Bytes, member.Path))
	require.NoError(t, err)
	current = *parsedCurrent
	cfg := &config.Configs{FlagsConfig: &config.ContextFlagsConfig{WorkingDir: dir, DbDir: dir},
		GeneralConfig: &config.Config{}, ConfigurationPathsHolder: &config.ConfigurationPathsHolder{MainConfig: persistedMain.Path, Nodes: nodes.Path, DRWA: overlay.Path}, NodesConfig: &config.NodesConfig{StartTime: 2}}
	cfg.GeneralConfig.GeneralSettings.ChainID = chain
	cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity = &config.DRWADeploymentIdentityConfig{}
	cfg.GeneralConfig.EpochStartConfig.GenesisEpoch = epoch
	cfg.GeneralConfig.HardforkRoundExclusions = []config.HardforkRoundExclusionConfig{{StartRound: 10, EndRound: 20}}
	parsed, err := readDRWAStartupRecord(fmt.Sprintf("%s:%d:%s", prior.SHA256, prior.Bytes, prior.Path))
	require.NoError(t, err)
	require.Equal(t, original.Programmes, parsed.Programmes)
	current.Limits = parsed.Limits
	chosen, err := selectDRWAStartupRole(parsed.Roles, cfg.FlagsConfig, chain, role.MainConfig.Path)
	require.NoError(t, err)
	_, err = startupConfiguration(parsed, chosen)
	require.NoError(t, err)
	previous, err := predecessorConfiguration(cfg, &current)
	require.NoError(t, err)
	require.NotZero(t, previous.RecordDigest)
	selected, err := startupConfiguration(&current, &drwaStartupRole{MainConfig: persistedMain})
	require.NoError(t, err)
	require.NotEqual(t, selected.MainConfigDigest, previous.MainConfigDigest)
	require.Equal(t, selected.RestartConfigDigest, previous.RestartConfigDigest)
	require.Equal(t, selected.Exclusions, previous.Exclusions)
	// Internal continuation does not relax the external CLI contract: the
	// original authenticated selection is retained as-is, and a CLI caller
	// cannot obtain persisted mode by relabelling the original record.
	t.Run("original sealed selection and external mode separation", func(t *testing.T) {
		originalCfg := *cfg
		general := *cfg.GeneralConfig
		paths := *cfg.ConfigurationPathsHolder
		paths.MainConfig = originalMain.Path
		general.GeneralSettings.DRWAInitialProgrammeInputs = parsed.Programmes
		originalCfg.GeneralConfig, originalCfg.ConfigurationPathsHolder = &general, &paths
		require.NoError(t, bindDRWAStartupRecord(&originalCfg, parsed))
		startup := originalCfg.DRWAInitialProgrammeStartup
		require.False(t, startup.Persisted)
		require.Nil(t, startup.PredecessorConfiguration)
		require.Equal(t, previous, startup.SelectedConfiguration)
		require.Equal(t, role.OriginalDatabasePath, startup.OriginalDatabasePath)
		withProvenance := *parsed
		withProvenance.Roles = append([]drwaStartupRole(nil), parsed.Roles...)
		withProvenance.Roles[0].Provenance = current.Roles[0].Provenance
		require.ErrorIs(t, bindDRWAStartupRecord(&originalCfg, &withProvenance), errDRWAStartupRecord)
		require.Same(t, startup, originalCfg.DRWAInitialProgrammeStartup)
		forged := *parsed
		forged.Mode = "persisted"
		require.ErrorIs(t, bindDRWAStartupRecord(&originalCfg, &forged), errDRWAStartupRecord)
		forged.Programmes = nil
		require.ErrorIs(t, bindDRWAStartupRecord(&originalCfg, &forged), errDRWAStartupRecord)
		require.Same(t, startup, originalCfg.DRWAInitialProgrammeStartup)
	})
	require.NoError(t, bindDRWAStartupRecord(cfg, &current))
	require.Equal(t, sha256.Sum256(x42StartupCapture(t)), cfg.DRWAInitialProgrammeCompanion.PersistedProvenancePin)
	require.True(t, cfg.DRWAInitialProgrammeCompanion.OriginalRoleBound)
	require.EqualValues(t, 1, cfg.DRWAInitialProgrammeCompanion.OriginalExecutingRole)
	require.Equal(t, previous, cfg.DRWAInitialProgrammeStartup.PredecessorConfiguration)
	require.Equal(t, selected, cfg.DRWAInitialProgrammeStartup.SelectedConfiguration)
	for _, change := range []func(*drwaStartupRecordInput){
		func(r *drwaStartupRecordInput) { r.Roles[0].Provenance = drwaStartupMember{} },
		func(r *drwaStartupRecordInput) { r.Roles[0].Provenance.SHA256 = fmt.Sprintf("%064x", 1) },
	} {
		bad := current
		bad.Roles = append([]drwaStartupRole(nil), current.Roles...)
		change(&bad)
		cfg.DRWAInitialProgrammeStartup = nil
		require.ErrorIs(t, bindDRWAStartupRecord(cfg, &bad), errDRWAStartupRecord)
		require.Nil(t, cfg.DRWAInitialProgrammeStartup)
	}
	require.NoError(t, bindDRWAStartupRecord(cfg, &current))
	cfg.GeneralConfig.HardforkRoundExclusions = nil
	require.ErrorIs(t, bindDRWAStartupRecord(cfg, &current), errDRWAStartupRecord)
	cfg.GeneralConfig.HardforkRoundExclusions = selected.Exclusions
	badRestart := current
	badRestart.Predecessor = drwaStartupMember{}
	cfg.DRWAInitialProgrammeStartup = nil
	require.ErrorIs(t, bindDRWAStartupRecord(cfg, &badRestart), errDRWAStartupRecord)
	require.Nil(t, cfg.DRWAInitialProgrammeStartup)
	changed, err := startupConfiguration(&current, &drwaStartupRole{MainConfig: otherMain})
	require.NoError(t, err)
	require.NotEqual(t, selected.RestartConfigDigest, changed.RestartConfigDigest)
	for _, main := range []drwaStartupMember{badMain, originalMain, {Path: filepath.Join(dir, "absent")}} {
		_, err := startupConfiguration(&current, &drwaStartupRole{MainConfig: main})
		require.Error(t, err)
	}
	for _, change := range []func(*drwaStartupRecordInput){
		func(r *drwaStartupRecordInput) { r.Predecessor = drwaStartupMember{} },
		func(r *drwaStartupRecordInput) { r.ChainID = "other" },
		func(r *drwaStartupRecordInput) { r.GenesisEpoch = nil },
	} {
		bad := current
		change(&bad)
		_, err := predecessorConfiguration(cfg, &bad)
		require.Error(t, err)
	}
	t.Run("retained history budget remains bound to the same sealed node role", func(t *testing.T) {
		originalWithHistory := original
		originalWithHistory.Roles = append([]drwaStartupRole(nil), original.Roles...)
		budget := config.DRWANativeHistoryLimits{Bytes: 24576, Entries: 64}
		originalWithHistory.Roles[0].NativeHistory = budget
		pinned := makeRecord("original-history-record.toml", originalWithHistory)
		bind := func(name string, limit config.DRWANativeHistoryLimits) (*config.Configs, error) {
			t.Helper()
			restart := current
			restart.Predecessor = pinned
			restart.Roles = append([]drwaStartupRole(nil), current.Roles...)
			restart.Roles[0].NativeHistory = limit
			member := makeRecord(name+".toml", restart)
			sealed, err := readDRWAStartupRecord(fmt.Sprintf("%s:%d:%s", member.SHA256, member.Bytes, member.Path))
			require.NoError(t, err)
			restartConfig := *cfg
			flags := *cfg.FlagsConfig
			restartConfig.FlagsConfig = &flags
			before := restartConfig.DRWAInitialProgrammeStartup
			if err = bindDRWAStartupRecord(&restartConfig, sealed); err != nil {
				require.Same(t, before, restartConfig.DRWAInitialProgrammeStartup)
				return nil, err
			}
			return &restartConfig, nil
		}
		got, err := bind("same-budget", budget)
		require.NoError(t, err)
		require.Equal(t, budget, got.DRWAInitialProgrammeCompanion.NativeHistory)
		require.Equal(t, current.Limits.AggregateBytes, got.DRWAInitialProgrammeStartup.Limits.AggregateBytes)
		require.Equal(t, role.OriginalDatabasePath, got.DRWAInitialProgrammeStartup.OriginalDatabasePath)
		for _, limit := range []struct {
			name   string
			budget config.DRWANativeHistoryLimits
		}{
			{"omitted-budget", config.DRWANativeHistoryLimits{}},
			{"changed-entries", config.DRWANativeHistoryLimits{Bytes: budget.Bytes, Entries: budget.Entries + 1}},
			{"incomplete-budget", config.DRWANativeHistoryLimits{Bytes: budget.Bytes}},
			// EXT-6: the ACK partition is part of the bound selection, and a pair.
			{"changed-ack-partition", config.DRWANativeHistoryLimits{Bytes: budget.Bytes, Entries: budget.Entries, AckBytes: 16384, AckEntries: 32}},
			{"incomplete-ack-partition", config.DRWANativeHistoryLimits{Bytes: budget.Bytes, Entries: budget.Entries, AckBytes: 16384}},
			{"negative-ack-partition", config.DRWANativeHistoryLimits{Bytes: budget.Bytes, Entries: budget.Entries, AckBytes: -1, AckEntries: -1}},
		} {
			got, err := bind(limit.name, limit.budget)
			require.Equal(t, errDRWAStartupRecord, err)
			require.Nil(t, got)
		}
	})
	t.Run("EXT-6 ACK partition is bound as a positive pair", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			limit config.DRWANativeHistoryLimits
			ok    bool
		}{
			{"pair", config.DRWANativeHistoryLimits{Bytes: 24576, Entries: 64, AckBytes: 16384, AckEntries: 32}, true},
			{"bytes-only", config.DRWANativeHistoryLimits{Bytes: 24576, Entries: 64, AckBytes: 16384}, false},
			{"entries-only", config.DRWANativeHistoryLimits{Bytes: 24576, Entries: 64, AckEntries: 32}, false},
			{"negative", config.DRWANativeHistoryLimits{Bytes: 24576, Entries: 64, AckBytes: -1, AckEntries: -1}, false},
		} {
			// The predecessor and the restart carry the same selection, so
			// only the pair rule can refuse.
			originalWithAck := original
			originalWithAck.Roles = append([]drwaStartupRole(nil), original.Roles...)
			originalWithAck.Roles[0].NativeHistory = tc.limit
			pinned := makeRecord("original-ack-"+tc.name+".toml", originalWithAck)
			restart := current
			restart.Predecessor = pinned
			restart.Roles = append([]drwaStartupRole(nil), current.Roles...)
			restart.Roles[0].NativeHistory = tc.limit
			member := makeRecord("restart-ack-"+tc.name+".toml", restart)
			sealed, err := readDRWAStartupRecord(fmt.Sprintf("%s:%d:%s", member.SHA256, member.Bytes, member.Path))
			require.NoError(t, err)
			restartConfig := *cfg
			flags := *cfg.FlagsConfig
			restartConfig.FlagsConfig = &flags
			err = bindDRWAStartupRecord(&restartConfig, sealed)
			if tc.ok {
				require.NoError(t, err, tc.name)
				require.Equal(t, tc.limit, restartConfig.DRWAInitialProgrammeCompanion.NativeHistory)
			} else {
				require.Equal(t, errDRWAStartupRecord, err, tc.name)
			}
		}
	})
	cfg.FlagsConfig.WorkingDir = filepath.Join(dir, "different")
	_, err = predecessorConfiguration(cfg, &current)
	require.Error(t, err)
}
