package d16qualification

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// Test-only diagnostic projection, without actual roots, counts or acquisition.
func TestOrdinaryD16ReportRootAndDigestRepresentation(t *testing.T) {
	b := fixtureBinding(t, "observer1")
	at := time.UnixMilli(1720000000000)
	original := OriginalStore(b, at, 0)
	// Before the native account owner has supplied its root, the collected
	// pair is not sufficient to associate its count with a shard.
	account := PreGenesis(b, at.Add(time.Second), nil, 0)
	require.False(t, freshOriginalRole(freshOwnerRolePair{original: &original, account: &account}))

	var digest [32]byte
	copy(digest[:], bytes.Repeat([]byte{0x12}, len(digest)))
	view := RetentionSnapshotDigest(digest)
	require.NotNil(t, view)
	require.NotNil(t, view.Hex)
	require.Equal(t, "hex32", view.Encoding)
	require.Equal(t, hex.EncodeToString(digest[:]), *view.Hex)
	require.True(t, isHex(*view.Hex, len(digest)))
	require.False(t, isHex("", len(digest))) // report digest has not arrived

	// The native startup configuration has not yet been selected and its
	// output identity cannot be populated by choosing a role label alone.
	pending := &config.DRWAInitialProgrammeStartup{SelectedConfiguration: &config.DRWAStartupConfiguration{}}
	got, available := NativeBinding(pending, "/ordinary-fixture/observer1")
	require.False(t, available)
	require.Empty(t, got)
}
