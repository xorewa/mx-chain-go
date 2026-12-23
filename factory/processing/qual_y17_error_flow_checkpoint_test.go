package processing

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// A persisted progress record is local, and the first failed decode remains
// visible to an operator after restart instead of becoming an unnamed fault.
func TestQualY17PersistedProgressDecodeCauses(t *testing.T) {
	for _, name := range []string{"INITIAL checkpoint", "INITIAL cursor", "selected-meta checkpoint"} {
		t.Run(name, func(t *testing.T) {
			c := newJChain(t, 91)
			source := c.selectedMetaSource()
			identity := make([]byte, source.hasher.Size())
			var key []byte
			var read func() error
			switch name {
			case "INITIAL checkpoint":
				key = initialNativeCheckpointKey(identity)
				read = func() error { _, err := source.loadInitialNativeCheckpoint(identity); return err }
			case "INITIAL cursor":
				key = initialNativeCursorStoreKey(initialNativeCanonical)
				read = func() error { _, err := source.loadInitialNativeCursor(initialNativeCanonical); return err }
			case "selected-meta checkpoint":
				key = []byte(selectedMetaCheckpointLatestKey)
				read = func() error { _, err := source.readSelectedMetaCheckpoint(selectedMetaCheckpointLatestKey); return err }
			}
			require.NoError(t, source.retention.store.Put(key, []byte("{")))
			err := read()
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			var syntax *json.SyntaxError
			require.ErrorAs(t, err, &syntax)
		})
	}
}

func TestQualY17C7BundleDecodeCause(t *testing.T) {
	_, err := c7DecodeBundle([]byte("{\"x\":}"))
	require.ErrorIs(t, err, ErrC7Bundle)
	var syntax *json.SyntaxError
	require.ErrorAs(t, err, &syntax)
}

func TestQualY17C7StartupDigestDecodeCause(t *testing.T) {
	err := c7CheckStartupDigest(&C7Bundle{StartupSHA256: strings.Repeat("g", 64)})
	require.ErrorIs(t, err, ErrC7Bundle)
	var invalid hex.InvalidByteError
	require.ErrorAs(t, err, &invalid)
}
