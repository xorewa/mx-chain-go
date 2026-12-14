//go:build !linux

package processing

type drwaIdentityDirectory struct{}

func (*drwaIdentityDirectory) provenance() drwaProvenanceDirectory { return nil }

// The native original-output capture runs on Linux. Preserve identity
// startup on other platforms and expose no unanchored recovery reader.
func openDRWAIdentityDirectory(path string) (string, *drwaIdentityDirectory, error) {
	return path, nil, nil
}

func openDRWAExistingIdentityDirectory(path string) (string, drwaProvenanceDirectory, error) {
	return path, nil, nil
}
