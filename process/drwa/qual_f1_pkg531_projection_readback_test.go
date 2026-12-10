package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

// Detached fixture only: verify the exact existing experimental record bytes,
// not native arm admission, source proof, debit or settlement.
func TestQualF1Pkg531DetachedProjectionReadback(t *testing.T) {
	f := qualGovernedActionNew(t)
	f.p.class = []byte(administrativeTransferClass)
	envelope, digest, id := f.expected(100)
	f.h.envelope = bytes.Clone(envelope)
	for _, shard := range []uint32{0, 1, 2} {
		h := &sp253ArmHost{qualGovernedActionHost: f.h,
			binding: administrativeTransferBinding{source: sp253Address(shard), destination: sp253Address((shard + 1) % 3),
				shard: shard, purpose: "synthetic-review-only", authorizationClass: "HOLDER_RECOVERY"}}
		record := &governedActionRecord{envelope: bytes.Clone(envelope), digest: bytes.Clone(digest), id: bytes.Clone(id),
			proposal: f.p, window: governedActionWindow{proposedAt: 100, earliest: 105, validUntil: 120},
			status: "IN_PROGRESS", started: 105, expiry: 112}
		// Independent existing protobuf framing and big-endian coordinate.
		wantKey := append([]byte(sourceGrantPrefix), qualRecordFrame(f.p.token, h.binding.source, id)...)
		wantProjection := qualRecordFrame(f.p.token, h.binding.source, id, digest, binary.BigEndian.AppendUint64(nil, 112), envelope)
		p, gotShard, err := administrativeTransferProjection(record, h)
		require.NoError(t, err)
		require.Equal(t, shard, gotShard)
		key, projection, err := encodeSourceGrantProjection(f.g.codec, p)
		require.NoError(t, err)
		require.Equal(t, wantKey, key)
		require.Equal(t, wantProjection, projection)

		for _, row := range []struct {
			status, reason string
			effect         []byte
		}{
			{"OPEN", "", nil},
			{"CONSUMED", "", digest},
			{"CLOSED_UNUSED", "EXPIRED", nil},
			{"CLOSED_UNUSED", "STALE_BINDING", nil},
		} {
			raw := qualRecordFrame(wantProjection, []byte(row.status), []byte(row.reason), row.effect)
			status, reason, effect, err := decodeSourceGrantRecord(f.g.codec, projection, raw)
			require.NoError(t, err)
			require.Equal(t, row.status, status)
			require.Equal(t, row.reason, reason)
			require.True(t, bytes.Equal(row.effect, effect))
		}

		// Returned projection byte slices are detached from both owners.
		for _, field := range [][]byte{p.token, p.source, p.action, p.digest, p.body} {
			field[0] ^= 1
		}
		again, _, err := administrativeTransferProjection(record, h)
		require.NoError(t, err)
		key, projection, err = encodeSourceGrantProjection(f.g.codec, again)
		require.NoError(t, err)
		require.Equal(t, wantKey, key)
		require.Equal(t, wantProjection, projection)
		require.Zero(t, h.emits)
		require.Zero(t, h.finalizes)
	}
}
