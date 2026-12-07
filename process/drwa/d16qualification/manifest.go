package d16qualification

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

// BoundObservation is the exact package/source binding of a native owner
// line. The qualification operator must separately authenticate its local
// transport and the exact binary execution; binding alone is no admission.
type BoundObservation struct {
	ManifestSHA256      string      `json:"manifest_sha256"`
	NativePackageSHA256 string      `json:"native_package_sha256"`
	NodeCommit          string      `json:"node_commit"`
	NodeTree            string      `json:"node_tree"`
	DeployCommit        string      `json:"deploy_commit"`
	Observation         Observation `json:"observation"`
}

type manifestMember struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type packageManifest struct {
	Schema string `json:"schema"`
	Node   struct {
		Commit string `json:"commit"`
		Tree   string `json:"tree"`
	} `json:"node"`
	NativeIdentity struct {
		SHA256 string `json:"sha256"`
	} `json:"native_package_identity"`
	FrozenOperator struct {
		DeployCommit string `json:"canonical_deploy_commit"`
	} `json:"frozen_operator"`
	Members map[string]manifestMember `json:"members"`
	Roles   []struct {
		ID string `json:"id"`
	} `json:"roles"`
}

func isHex(value string, byteLen int) bool {
	if len(value) != byteLen*2 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// BindManifest joins only explicitly supplied immutable public manifest bytes
// to a native owner line. Neither follows manifest paths nor asserts that an
// untrusted line originated from the actual running native process.
func BindManifest(raw []byte, expectedManifest, expectedNative string, observation Observation) (BoundObservation, error) {
	refused := errors.New("D16 qualification manifest binding unavailable")
	digest := sha256.Sum256(raw)
	if expectedManifest != hex.EncodeToString(digest[:]) || !isHex(expectedNative, 32) {
		return BoundObservation{}, refused
	}
	var manifest packageManifest
	if json.Unmarshal(raw, &manifest) != nil || manifest.Schema != "f3-sealed-localnet-manifest-v1" ||
		manifest.NativeIdentity.SHA256 != expectedNative || !isHex(manifest.Node.Commit, 20) ||
		!isHex(manifest.Node.Tree, 20) || !isHex(manifest.FrozenOperator.DeployCommit, 20) ||
		observation.Schema != Schema || !validRole(observation.Binding.Role) {
		return BoundObservation{}, refused
	}
	role := observation.Binding.Role
	matches := 0
	for _, candidate := range manifest.Roles {
		if candidate.ID == role {
			matches++
		}
	}
	mainMember := "node/config/config_validator.toml"
	if strings.HasPrefix(role, "observer") {
		mainMember = "node/config/config_observer.toml"
	}
	for key, observed := range map[string]string{
		"node/config/drwa-startup-record.json": observation.Binding.StartupRecordSHA256,
		mainMember:                             observation.Binding.MainConfigSHA256,
		"node/node":                            observation.Binding.ReleaseBinarySHA256,
	} {
		member, ok := manifest.Members[key]
		if !ok || member.Bytes <= 0 || !isHex(observed, 32) || member.SHA256 != observed {
			return BoundObservation{}, refused
		}
	}
	if matches != 1 {
		return BoundObservation{}, refused
	}
	return BoundObservation{
		ManifestSHA256: expectedManifest, NativePackageSHA256: expectedNative,
		NodeCommit: manifest.Node.Commit, NodeTree: manifest.Node.Tree,
		DeployCommit: manifest.FrozenOperator.DeployCommit, Observation: observation,
	}, nil
}
