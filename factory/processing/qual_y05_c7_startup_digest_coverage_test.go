package processing

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A syntactically valid digest must still bind nonzero canonical bytes.
// This checks the input gate only; it appoints no C7 authority.
func TestY05C7StartupDigestRequiresCanonicalNonzeroBytes(t *testing.T) {
	digest := sha256.Sum256([]byte("SYNTHETIC-FIXTURE startup bytes"))
	canonical := hex.EncodeToString(digest[:])
	for _, tc := range []struct {
		name, input string
		accept      bool
	}{
		{"zero digest", strings.Repeat("0", 2*sha256.Size), false},
		{"upper-case digest", strings.ToUpper(canonical), false},
		{"canonical digest", canonical, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := c7CheckStartupDigest(&C7Bundle{StartupSHA256: tc.input})
			if tc.accept {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrC7Bundle)
		})
	}
}
