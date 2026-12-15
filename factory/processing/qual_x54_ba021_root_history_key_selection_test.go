package processing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The fixture is the exact X65 R1 admission, not a value chosen by this test.
func x54BA021AdmittedHistoryHex(t *testing.T) [3]string {
	t.Helper()
	raw, err := os.ReadFile("../../process/drwa/testdata/q03_root_values.json")
	require.NoError(t, err)
	digest := sha256.Sum256(raw)
	require.Equal(t, "d8895928c8b67752574881ff355e3e197303a14bd9d12a95df7fc8557d6b825c", hex.EncodeToString(digest[:]))
	var packet struct {
		RootSets []struct {
			LineageByte          uint8 `json:"lineage_byte"`
			NativeSelectedRecord struct {
				HistoryKeyHex string `json:"history_key_hex"`
			} `json:"native_selected_record"`
		} `json:"root_sets"`
	}
	require.NoError(t, json.Unmarshal(raw, &packet))
	require.Len(t, packet.RootSets, 3)
	var keys [3]string
	for i, item := range packet.RootSets {
		require.Equal(t, uint8(i+1), item.LineageByte)
		keys[i] = item.NativeSelectedRecord.HistoryKeyHex
	}
	return keys
}

func x54BA021PinnedHistoryCandidateRaw(t *testing.T, lineage uint8, keys [3]string, classified bool) (*factoryCore.DRWAConfigurationCandidate, error) {
	t.Helper()
	profile := fmt.Sprintf("DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = %t\nMaxCertificateValidityMilliseconds = 100\nRootHistorySelectedLineage = %d\nRootHistoryKeyAdminHex = %q\nRootHistoryKeyRecoveryHex = %q\nRootHistoryKeyNetworkHex = %q\n", classified, lineage, keys[0], keys[1], keys[2])
	path := filepath.Join(t.TempDir(), "drwa.toml")
	require.NoError(t, os.WriteFile(path, []byte(profile), 0600))
	return factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(qualS1EffectiveConfigs(t), path,
		sha256.Sum256([]byte(profile)), int64(len(profile)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
}

func x54BA021PinnedHistoryCandidate(t *testing.T, lineage uint8, keys [3]string, classified bool) *factoryCore.DRWAConfigurationCandidate {
	t.Helper()
	candidate, err := x54BA021PinnedHistoryCandidateRaw(t, lineage, keys, classified)
	require.NoError(t, err)
	return candidate
}

func TestC2JRootHistoryKeySelectionFromPinnedSyntheticProfile(t *testing.T) {
	keys := x54BA021AdmittedHistoryHex(t)
	for lineage := uint8(1); lineage <= 3; lineage++ {
		t.Run(fmt.Sprintf("lineage_%d", lineage), func(t *testing.T) {
			candidate := x54BA021PinnedHistoryCandidate(t, lineage, keys, true)
			selected, err := selectSyntheticRootHistoryKey(candidate)
			require.NoError(t, err)
			want, err := hex.DecodeString(keys[lineage-1])
			require.NoError(t, err)
			require.Equal(t, want, selected)
			selected[0] ^= 1
			again, err := selectSyntheticRootHistoryKey(candidate)
			require.NoError(t, err)
			require.Equal(t, want, again, "a caller cannot change the pinned selection")
		})
	}
	for _, tc := range []struct {
		name    string
		lineage uint8
		change  func(*[3]string)
	}{
		{"missing_admin", 1, func(k *[3]string) { k[0] = "" }},
		{"missing_recovery", 2, func(k *[3]string) { k[1] = "" }},
		{"missing_network", 3, func(k *[3]string) { k[2] = "" }},
		{"foreign_history", 1, func(k *[3]string) { k[0] = hex.EncodeToString([]byte("ELRONDDRWA@foreign")) }},
		{"x43_credit_key_in_history_slot", 1, func(k *[3]string) {
			// X43 BA-023 KEY_MATRIX.tsv: phase_1, lineage 1. Credit and history IDs differ.
			k[0] = hex.EncodeToString([]byte("ELRONDdrwa/root-credit/v1/baf375f06bc8ccba3104480625a9ce79a417e1601f94140b982f1f51e4075dae"))
		}},
		{"invalid_hex", 1, func(k *[3]string) { k[0] = "zz" }},
		{"noncanonical_hex", 1, func(k *[3]string) { k[0] = strings.ToUpper(k[0]) }},
		{"duplicate", 1, func(k *[3]string) { k[1] = k[0] }},
		{"no_lineage", 0, func(*[3]string) {}},
		{"foreign_lineage", 4, func(*[3]string) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := keys
			tc.change(&changed)
			selected, err := selectSyntheticRootHistoryKey(x54BA021PinnedHistoryCandidate(t, tc.lineage, changed, true))
			require.ErrorIs(t, err, drwa.ErrRootEffectivity)
			require.Nil(t, selected)
		})
	}
	var absent [3]string
	selected, err := selectSyntheticRootHistoryKey(x54BA021PinnedHistoryCandidate(t, 0, absent, true))
	require.NoError(t, err)
	require.Nil(t, selected, "an absent allocation remains unselected")
	ordinary, _, _ := qualS1OverlayCandidate(t, 12)
	selected, err = selectSyntheticRootHistoryKey(ordinary)
	require.NoError(t, err)
	require.Nil(t, selected, "an ordinary profile cannot bind synthetic keys")
	selected, err = selectSyntheticRootHistoryKey(nil)
	require.NoError(t, err)
	require.Nil(t, selected)
	invalid, err := x54BA021PinnedHistoryCandidateRaw(t, 1, keys, false)
	require.Nil(t, invalid)
	require.ErrorContains(t, err, "root history keys require the pinned synthetic qualification profile")
}

func TestC2JRootHistoryKeySelectionBindsFactoryOwner(t *testing.T) {
	keys := x54BA021AdmittedHistoryHex(t)
	node := qualSP225MetaNode(t, true, qualSP225GenesisStore(t, qualSP225Regulated))
	r22ClassifiedMetaConfigure(t, node.pcf, 12)
	node.pcf.drwaConfigurationCandidate = x54BA021PinnedHistoryCandidate(t, 2, keys, true)
	owners := qualSP238Owners(t, node)
	require.True(t, owners.rootHistory.HasNativeSelectedParent())
	require.True(t, owners.rootHistory.HasSelectedHistoryKey())
	require.NotNil(t, owners.rootSource)
	require.NotNil(t, owners.rootEffectivity)
	_, err := owners.rootSource.ReadSelectedRoot()
	require.Error(t, err, "selected key bytes alone cannot synthesize a committed history")
	bad := qualSP225MetaNode(t, true, qualSP225GenesisStore(t, qualSP225Regulated))
	keys[1] = "00"
	bad.pcf.drwaConfigurationCandidate = x54BA021PinnedHistoryCandidate(t, 2, keys, true)
	before, err := bad.user.RootHash()
	require.NoError(t, err)
	journal := bad.user.JournalLen()
	owner, err := bad.pcf.newDRWAFinalityImport(bad.user, &processMocks.HeaderValidatorMock{})
	require.ErrorIs(t, err, drwa.ErrRootEffectivity)
	require.Nil(t, owner, "a mismatched profile creates no finality owner")
	after, err := bad.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, bad.user.JournalLen())
}
