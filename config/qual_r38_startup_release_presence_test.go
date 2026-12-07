package config

import (
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
)

// Present describes whether both sealed release data fields exist. It
// never authenticates a running binary or proves an appointment.
func TestQualR38StartupReleaseBinaryPresence(t *testing.T) {
	digest := sha256.Sum256([]byte("local release-data specimen"))
	for _, tc := range []struct {
		name string
		pin  DRWAStartupReleaseBinary
		want bool
	}{
		{"absent", DRWAStartupReleaseBinary{}, false},
		{"digest only", DRWAStartupReleaseBinary{Digest: digest}, false},
		{"length only", DRWAStartupReleaseBinary{Bytes: 1}, false},
		{"negative length", DRWAStartupReleaseBinary{Digest: digest, Bytes: -1}, false},
		{"both present", DRWAStartupReleaseBinary{Digest: digest, Bytes: 1}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.pin.Present())
		})
	}
}
