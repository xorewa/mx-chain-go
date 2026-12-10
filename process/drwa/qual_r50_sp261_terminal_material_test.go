package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// Native local owner readback with labelled P11 fixture and a TEST ONLY
// canonical-result observation. No emission, positive admission, real block
// proof, or runtime commitment is established by this data round trip.
func TestQualR50SP261TerminalMaterialNative(t *testing.T) {
	for _, profile := range []string{syntheticBurnAndRetire, syntheticPreserveAndClose} {
		for _, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
			store, roots, effects, recovery, head := qualR50LocalTerminalFixture(t, profile, shard, "")
			before, journal := qualSP224State(t, store)
			local, err := readLocalTerminalRecords(roots, effects, recovery, head, shard)
			require.NoError(t, err)
			got, err := nativeTerminalAttestationMaterial(roots, effects, recovery, head, shard)
			require.NoError(t, err)
			c := roots.codec
			require.Equal(t, c.hasher.Compute(string(got.body)), got.hash)
			require.Equal(t, local.recovery, got.recovery)
			require.Equal(t, local.supplyRecord, got.supplyRecord)
			require.Equal(t, local.positionRecord, got.positionRecord)
			result := terminalCanonicalAttestation{body: bytes.Clone(got.body),
				blockHash: c.hasher.Compute("TEST ONLY result block"), stateRoot: bytes.Clone(before)}
			a, err := readTerminalAttestationMaterial(roots, head, shard, result, local)
			require.NoError(t, err)
			require.True(t, terminalShardMatches(head, a, shard))
			require.Equal(t, got.hash, a.attestationHash)
			require.Equal(t, before, a.stateRoot)
			// A repeated read preserves the same canonical body and native root.
			again, err := nativeTerminalAttestationMaterial(roots, effects, recovery, head, shard)
			require.NoError(t, err)
			require.Equal(t, got, again)
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
			got.recovery[0] ^= 1
			require.Equal(t, local.recovery, a.recovery)
		}
	}
}

func TestQualR50SP261TerminalMaterialUnavailable(t *testing.T) {
	_, roots, effects, recovery, head := qualR50LocalTerminalFixture(t, syntheticPreserveAndClose, 1, "")
	local, err := readLocalTerminalRecords(roots, effects, recovery, head, 1)
	require.NoError(t, err)
	_, err = nativeTerminalAttestationMaterial(roots, nil, recovery, head, 1)
	require.Error(t, err)
	for _, tc := range []struct {
		name   string
		change func(*terminalReadbackHead, *terminalLocalRecords, *uint32, **registrationRecords)
	}{
		{"no codec", func(_ *terminalReadbackHead, _ *terminalLocalRecords, _ *uint32, c **registrationRecords) { *c = nil }},
		{"no current head", func(h *terminalReadbackHead, _ *terminalLocalRecords, _ *uint32, _ **registrationRecords) {
			h.adminComplete = false
		}},
		{"no configured shard", func(_ *terminalReadbackHead, _ *terminalLocalRecords, s *uint32, _ **registrationRecords) { *s = 3 }},
		{"nonempty effects", func(_ *terminalReadbackHead, l *terminalLocalRecords, _ *uint32, _ **registrationRecords) {
			l.openCount = 1
		}},
		{"no effect root", func(_ *terminalReadbackHead, l *terminalLocalRecords, _ *uint32, _ **registrationRecords) {
			l.openRoot = nil
		}},
		{"no recovery", func(_ *terminalReadbackHead, l *terminalLocalRecords, _ *uint32, _ **registrationRecords) {
			l.recovery = nil
		}},
		{"no local origin record", func(_ *terminalReadbackHead, l *terminalLocalRecords, _ *uint32, _ **registrationRecords) {
			l.supplyRecord = nil
		}},
		{"no local frozen record", func(_ *terminalReadbackHead, l *terminalLocalRecords, _ *uint32, _ **registrationRecords) {
			l.positionRecord = nil
		}},
		{"unavailable record capacity", func(_ *terminalReadbackHead, l *terminalLocalRecords, _ *uint32, c **registrationRecords) {
			l.recovery = make([]byte, (*c).maxBytes+1)
		}},
		{"unavailable body capacity", func(_ *terminalReadbackHead, _ *terminalLocalRecords, _ *uint32, c **registrationRecords) {
			copy := **c
			copy.maxBytes = 200
			*c = &copy
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, l, shard, codec := head, local, uint32(1), roots.codec
			tc.change(&h, &l, &shard, &codec)
			got, err := encodeTerminalAttestationMaterial(codec, h, shard, l)
			require.Error(t, err)
			require.Equal(t, terminalAttestationMaterial{}, got)
		})
	}
	m, err := nativeTerminalAttestationMaterial(roots, effects, recovery, head, 1)
	require.NoError(t, err)
	// Absent canonical observation is not an attestation.
	for _, result := range []terminalCanonicalAttestation{
		{}, {body: m.body, blockHash: make([]byte, common.HashSize)},
		{blockHash: make([]byte, common.HashSize), stateRoot: make([]byte, common.HashSize)},
	} {
		a, err := readTerminalAttestationMaterial(roots, head, 1, result, local)
		require.Error(t, err)
		require.Equal(t, terminalShardReadback{}, a)
	}
}
