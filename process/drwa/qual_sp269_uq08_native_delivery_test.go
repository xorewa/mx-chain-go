package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa/uq08oracle"
	"github.com/stretchr/testify/require"
)

// SQ-18 P4-A component check: the proposed delivery schedule accepts only
// exact native canonical admin envelopes from the pinned carrier codec. It
// does not inject a P2P message or claim a localnet fault result.
func TestQualSP269UQ08NativeDeliveryInterface(t *testing.T) {
	f := qualAdminNew(t)
	operation := hex.EncodeToString(f.e.effectID)
	envelope := func(raw []byte) uq08oracle.Envelope {
		sum := sha256.Sum256(raw)
		return uq08oracle.Envelope{OperationHash: operation, EffectLegHash: hex.EncodeToString(f.e.legID), SHA256: hex.EncodeToString(sum[:]), Bytes: bytes.Clone(raw)}
	}
	verify := func(e uq08oracle.Envelope) error {
		decoded, err := f.carrier.decode(e.Bytes)
		if err != nil || !bytes.Equal(decoded.effectID, f.e.effectID) ||
			hex.EncodeToString(decoded.legID) != e.EffectLegHash {
			return errors.New("native envelope identity or codec refused")
		}
		return nil
	}
	p := uq08oracle.DeliveryPlan{ManifestSHA256: hex.EncodeToString(f.e.effectID),
		SelectionSHA256: hex.EncodeToString(f.e.openCommitment), OperationHash: operation, LegHashes: []string{hex.EncodeToString(f.e.legID)},
		Mode: "duplicate", Envelopes: []uq08oracle.Envelope{envelope(f.encoded)}}
	// The fixture's effect and commitment are 32-byte native digests; these
	// stand only for a local component test, not a reviewed runtime selection.
	sequence, err := uq08oracle.PrepareDelivery(p, verify)
	require.NoError(t, err)
	require.Equal(t, f.encoded, sequence[0])
	require.Equal(t, f.encoded, sequence[1])
	forged := p
	forged.Envelopes = []uq08oracle.Envelope{envelope(append(bytes.Clone(f.encoded), 0))}
	_, err = uq08oracle.PrepareDelivery(forged, verify)
	require.Error(t, err, "native codec must reject a reframed duplicate")

	other := f.e
	other.legID = bytes.Repeat([]byte{0x7a}, len(f.e.legID))
	otherBytes, err := f.carrier.encode(other)
	require.NoError(t, err)
	p.Mode = "reorder"
	otherEnvelope := envelope(otherBytes)
	otherEnvelope.EffectLegHash = hex.EncodeToString(other.legID)
	p.Envelopes = []uq08oracle.Envelope{envelope(f.encoded), otherEnvelope}
	p.LegHashes = []string{hex.EncodeToString(f.e.legID), hex.EncodeToString(other.legID)}
	sequence, err = uq08oracle.PrepareDelivery(p, verify)
	require.NoError(t, err)
	require.Equal(t, otherBytes, sequence[0])
	require.Equal(t, f.encoded, sequence[1])
}

// Component-only R2 observation. These are actual native codec + P4-A
// scheduling costs, not P2 process-stop latency or P4 P2P/backlog bounds.
// No acceptance threshold is derived here; independent review is required.
func TestQualSP269UQ08NativeDeliveryMeasurement(t *testing.T) {
	f := qualAdminNew(t)
	operation := hex.EncodeToString(f.e.effectID)
	sum := sha256.Sum256(f.encoded)
	envelope := uq08oracle.Envelope{OperationHash: operation, EffectLegHash: hex.EncodeToString(f.e.legID),
		SHA256: hex.EncodeToString(sum[:]), Bytes: bytes.Clone(f.encoded)}
	plan := uq08oracle.DeliveryPlan{ManifestSHA256: operation,
		SelectionSHA256: hex.EncodeToString(f.e.openCommitment),
		OperationHash:   operation, LegHashes: []string{hex.EncodeToString(f.e.legID)}, Mode: "duplicate", Envelopes: []uq08oracle.Envelope{envelope}}
	verify := func(e uq08oracle.Envelope) error {
		decoded, err := f.carrier.decode(e.Bytes)
		if err != nil || !bytes.Equal(decoded.effectID, f.e.effectID) ||
			hex.EncodeToString(decoded.legID) != e.EffectLegHash {
			return errors.New("native codec or effect identity refused")
		}
		return nil
	}
	for trial := 1; trial <= 3; trial++ {
		result := testing.Benchmark(func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(f.encoded)))
			for i := 0; i < b.N; i++ {
				if _, err := uq08oracle.PrepareDelivery(plan, verify); err != nil {
					b.Fatal(err)
				}
			}
		})
		t.Logf("UQ08_R2_COMPONENT trial=%d native_envelope_bytes=%d ns_per_op=%d allocs_per_op=%d bytes_per_op=%d",
			trial, len(f.encoded), result.NsPerOp(), result.AllocsPerOp(), result.AllocedBytesPerOp())
	}
}
