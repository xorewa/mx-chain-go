//go:build drwa_d16_qualification

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/stretchr/testify/require"
)

// The exact existing public receipt reader must retain all ten native owner
// count fields, including explicit zero, unavailable, and full uint64 values;
// it must not promote them into a complete deployment-wide inventory. Both
// role-specific configuration identities and independent E05 fixture values
// are retained. These detached values are not observations of actual state.
func TestQualD16OrdinaryAllClassReceiptReadback(t *testing.T) {
	native, startup, binary := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	node, tree, deploy := strings.Repeat("d", 40), strings.Repeat("e", 40), strings.Repeat("f", 40)
	validatorMain, observerMain := strings.Repeat("1", 64), strings.Repeat("2", 64)
	member := func(digest string) map[string]any { return map[string]any{"sha256": digest, "bytes": 3} }
	manifestBytes, err := json.Marshal(map[string]any{
		"schema":                  "f3-sealed-localnet-manifest-v1",
		"node":                    map[string]string{"commit": node, "tree": tree},
		"native_package_identity": map[string]string{"sha256": native},
		"frozen_operator":         map[string]string{"canonical_deploy_commit": deploy},
		"roles":                   []map[string]string{{"id": "validator0"}, {"id": "observer1"}},
		"members": map[string]any{
			"node/config/drwa-startup-record.json": member(startup),
			"node/node":                            member(binary),
			"node/config/config_validator.toml":    member(validatorMain),
			"node/config/config_observer.toml":     member(observerMain),
		},
	})
	require.NoError(t, err)
	sum := sha256.Sum256(manifestBytes)
	manifestSHA := hex.EncodeToString(sum[:])

	for _, fixture := range []struct {
		role, main string
		epoch      uint32
		round      uint64
	}{
		{"validator0", validatorMain, 5, 41},
		{"observer1", observerMain, 6, math.MaxUint64},
	} {
		t.Run(fixture.role, func(t *testing.T) {
			binding := d16qualification.Binding{Role: fixture.role, StartupRecordSHA256: startup, MainConfigSHA256: fixture.main, ReleaseBinarySHA256: binary}
			observation := d16qualification.PreGenesis(binding, time.UnixMilli(1720000000123), bytes.Repeat([]byte{3}, 32), 0)
			observation.EffectiveActivation = &d16qualification.EffectiveActivationEvidence{
				EnforcementEpoch: fixture.epoch, SupernovaEpoch: fixture.epoch, SupernovaRound: fixture.round,
			}
			// Round-trip each class's public observation representation separately.
			// No owner completeness or global count follows from the test values.
			fields := []*d16qualification.Count{
				&observation.Classes.Intents, &observation.Classes.CEBs, &observation.Classes.AuthorityVersions,
				&observation.Classes.ImmutableCreation, &observation.Classes.PendingWork,
				&observation.Classes.Restrictions, &observation.Classes.ACKs, &observation.Classes.Replay,
				&observation.Classes.ParserReferences, &observation.Classes.ContinuationEntitlements,
			}
			for _, count := range fields {
				require.Nil(t, count.Count)
				require.Nil(t, count.Present)
				require.Equal(t, "unavailable", count.Availability)
			}
			// Exercise a detached mixed receipt rather than summing or treating
			// absence as zero. The next role reverses the selected field pattern.
			for i, count := range fields {
				position := i
				if fixture.role == "observer1" {
					position = 9 - i
				}
				switch position % 3 {
				case 0:
					n, present := uint64(0), false
					*count = d16qualification.Count{Count: &n, Present: &present, Availability: "observed"}
				case 1:
					n, present := uint64(math.MaxUint64), true
					*count = d16qualification.Count{Count: &n, Present: &present, Availability: "observed"}
				}
			}
			raw, err := json.Marshal(observation)
			require.NoError(t, err)
			payload, err := json.Marshal(bindingRequest{ManifestBytes: manifestBytes, ObservationBytes: raw, ExpectedManifest: manifestSHA, ExpectedNative: native})
			require.NoError(t, err)
			var out bytes.Buffer
			require.NoError(t, bind(bytes.NewReader(payload), &out))
			var got d16qualification.BoundObservation
			require.NoError(t, json.Unmarshal(out.Bytes(), &got))
			require.Equal(t, d16qualification.BoundObservation{
				ManifestSHA256: manifestSHA, NativePackageSHA256: native,
				NodeCommit: node, NodeTree: tree, DeployCommit: deploy, Observation: observation,
			}, got)
			require.Equal(t, fixture.main, got.Observation.Binding.MainConfigSHA256)
			require.Equal(t, fixture.epoch, got.Observation.EffectiveActivation.EnforcementEpoch)
			require.Equal(t, fixture.round, got.Observation.EffectiveActivation.SupernovaRound)
		})
	}
}
