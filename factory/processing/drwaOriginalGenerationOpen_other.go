//go:build !linux

package processing

// The native original-output capture runs on Linux. Preserve identity
// startup on other platforms and expose no unanchored recovery reader.
func openDRWAIdentityDirectory(path string) (string, drwaProvenanceDirectory, error) {
	return path, nil, nil
}
