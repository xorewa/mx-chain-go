package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// Detached positive canonical owner-envelope fixture; no storage service,
// account state, native runtime or qualification execution is used.
func TestQualD16OrdinaryRetentionOwnerEvidence(t *testing.T) {
	consumer := bytes.Repeat([]byte{1}, 32)
	reference := drwa.RegistrationAckReferenceSnapshot{Consumer: consumer, Token: []byte("fixture-token"),
		Effect: bytes.Repeat([]byte{3}, 32), Outcome: bytes.Repeat([]byte{4}, 32)}
	pin := func(n byte) finalityEvidencePin {
		return finalityEvidencePin{Unit: dataRetriever.BlockHeaderUnit, Hash: bytes.Repeat([]byte{n}, 32),
			Record: []byte("fixture-record"), Consumers: [][]byte{consumer},
			Registration: []drwa.RegistrationAckReferenceSnapshot{reference}}
	}
	for _, fixture := range []struct {
		entries  []finalityEvidencePin
		distinct uint64
	}{
		{[]finalityEvidencePin{}, 0},
		{[]finalityEvidencePin{pin(2)}, 1},
		{[]finalityEvidencePin{pin(2), pin(3)}, 1},
	} {
		entries := fixture.entries
		owner := &drwaFinalityEvidenceRetention{hashBytes: 32, maxEntries: 4, maxBytes: 4096}
		raw, err := json.Marshal(entries)
		require.NoError(t, err)
		require.NoError(t, owner.decode(raw))
		ordinaryRefs, err := owner.registrationAckReferences()
		require.NoError(t, err)
		require.Equal(t, fixture.distinct, uint64(len(ordinaryRefs)))
		m := &managedProcessComponents{processComponents: &processComponents{
			drwaQualificationRetention: owner,
			shardCoordinator:           &testscommon.ShardsCoordinatorMock{CurrentShard: 1, NoShards: 3},
		}}
		out := m.D16RetainedACKEvidence()
		require.NotNil(t, out)
		digest := sha256.Sum256(raw)
		require.Equal(t, hex.EncodeToString(digest[:]), *out.Snapshot.Hex)
		require.Equal(t, "native_retained_registration_ACK_references", out.Scope.Scope)
		require.Equal(t, "retention_snapshot_sha256", out.Scope.RootField)
		require.Equal(t, uint32(1), out.Scope.ShardID)
		require.Equal(t, fixture.distinct, *out.Scope.Count.Count)
		encoded, err := json.Marshal(out)
		require.NoError(t, err)
		require.NotContains(t, string(encoded), "fixture-consumer")
		require.NotContains(t, string(encoded), "fixture-record")
	}
}
