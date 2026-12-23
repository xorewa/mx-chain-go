package d16qualification

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestQualSP210DuplicateRoleAndStalePackageRefuse(t *testing.T) {
	binding := fixtureBinding(t, "observer1")
	native := strings.Repeat("a", 64)
	manifest := map[string]interface{}{
		"schema":                  "f3-sealed-localnet-manifest-v1",
		"node":                    map[string]string{"commit": strings.Repeat("b", 40), "tree": strings.Repeat("c", 40)},
		"native_package_identity": map[string]string{"sha256": native},
		"frozen_operator":         map[string]string{"canonical_deploy_commit": strings.Repeat("d", 40)},
		"members": map[string]manifestMember{
			"node/config/drwa-startup-record.json": {SHA256: binding.StartupRecordSHA256, Bytes: 3},
			"node/config/config_observer.toml":     {SHA256: binding.MainConfigSHA256, Bytes: 5},
			"node/node":                            {SHA256: binding.ReleaseBinarySHA256, Bytes: 7},
		},
		"roles": []map[string]string{{"id": binding.Role}},
	}
	observation := OriginalStore(binding, time.UnixMilli(1720000000000), 0)
	bind := func() (BoundObservation, error) {
		raw, err := json.Marshal(manifest)
		require.NoError(t, err)
		digest := sha256.Sum256(raw)
		return BindManifest(raw, hex.EncodeToString(digest[:]), native, observation)
	}
	bound, err := bind()
	require.NoError(t, err)
	require.Equal(t, binding.Role, bound.Observation.Binding.Role)
	baseline, err := json.Marshal(manifest)
	require.NoError(t, err)
	baselineDigest := sha256.Sum256(baseline)

	manifest["roles"] = []map[string]string{{"id": binding.Role}, {"id": binding.Role}}
	bound, err = bind()
	require.Error(t, err)
	require.Empty(t, bound)

	manifest["roles"] = []map[string]string{{"id": binding.Role}}
	manifest["members"].(map[string]manifestMember)["node/node"] = manifestMember{SHA256: strings.Repeat("e", 64), Bytes: 7}
	bound, err = bind()
	require.Error(t, err)
	require.Empty(t, bound)

	manifest["members"].(map[string]manifestMember)["node/node"] = manifestMember{SHA256: binding.ReleaseBinarySHA256, Bytes: 7}
	manifest["frozen_operator"] = map[string]string{"canonical_deploy_commit": strings.Repeat("e", 40)}
	raw, err := json.Marshal(manifest)
	require.NoError(t, err)
	bound, err = BindManifest(raw, hex.EncodeToString(baselineDigest[:]), native, observation)
	require.Error(t, err, "a changed package must not bind to the selected manifest digest")
	require.Empty(t, bound)
}
