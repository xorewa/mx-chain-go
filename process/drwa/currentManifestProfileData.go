package drwa

import "bytes"

// currentManifestProfileData is a detached view of the CEB's mandatory
// manifest/profile dependency. Its material is intentionally opaque: the
// dependency decoder verifies content identity, not profile admission or
// scope selection.
type currentManifestProfileData struct {
	reference LocalDependencyReference
	material  []byte
}

// readCurrentManifestProfileData resolves field 24 against the exact
// already-read dependency list. The caller has matched the decoded CEB to
// the current body's bytes and remains responsible for native currentness
// revalidation and independent competent scope selection.
func readCurrentManifestProfileData(current *currentLocalView, body *cebBody) (currentManifestProfileData, error) {
	var result currentManifestProfileData
	if current == nil || current.owner == nil || current.owner.codec == nil || body == nil ||
		current.epoch != body.epoch || !bytes.Equal(current.token, body.token) ||
		len(current.materials) != len(current.references)+2 ||
		string(body.manifest.Kind) != cebManifestKind {
		return result, ErrHolderDecisionAdmission
	}
	for i, ref := range current.references {
		if string(ref.kind) != cebManifestKind {
			continue
		}
		material := current.materials[i+2]
		if result.material != nil || !bytes.Equal(ref.id, body.manifest.ID) ||
			!bytes.Equal(ref.version, body.manifest.Version) || !bytes.Equal(ref.hash, body.manifest.Hash) ||
			len(material) == 0 || !bytes.Equal(current.owner.codec.hasher.Compute(string(material)), ref.hash) {
			return currentManifestProfileData{}, ErrHolderDecisionAdmission
		}
		result.reference = LocalDependencyReference{Kind: bytes.Clone(ref.kind), ID: bytes.Clone(ref.id),
			Version: bytes.Clone(ref.version), Hash: bytes.Clone(ref.hash)}
		result.material = bytes.Clone(material)
	}
	if result.material == nil {
		return result, ErrHolderDecisionAdmission
	}
	return result, nil
}
