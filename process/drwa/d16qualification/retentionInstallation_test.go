package d16qualification

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

func TestQualD16RetentionInstallationPair(t *testing.T) {
	b := fixtureBinding(t, "validator1")
	at := time.UnixMilli(1720000000000)
	account := PreGenesis(b, at, common.EmptyTrieHash, 0)
	observation := RetentionInstallation(b, at.Add(time.Second), "DRWAFinalityEvidenceRetentionUnit",
		&RetainedACKEvidence{
			Snapshot: RetentionSnapshotDigest(sha256.Sum256([]byte("[]"))),
			Scope: ObservedScope("ACKs", "drwaFinalityEvidenceRetention", "native_retained_registration_ACK_references",
				"distinct_registration_references", 1, "retention_snapshot_sha256", "durable_native_retention_envelope", 0),
		})
	pair := freshOwnerRolePair{account: &account, retention: &observation}
	require.True(t, freshRetentionInstallation(pair, 1))
	different := observation
	different.Binding.Role = "validator2"
	require.False(t, freshRetentionInstallation(freshOwnerRolePair{account: &account, retention: &different}, 1))
	different = observation
	different.Phase = "post_startup"
	require.False(t, freshRetentionInstallation(freshOwnerRolePair{account: &account, retention: &different}, 1))
	require.False(t, freshRetentionInstallation(freshOwnerRolePair{retention: &observation}, 1))
	unavailable := RetentionInstallation(b, at, "DRWAFinalityEvidenceRetentionUnit", nil)
	require.Nil(t, unavailable.RetentionInstallation)
	require.Nil(t, unavailable.RetentionSnapshotSHA256)
	require.Empty(t, unavailable.ClassScopes)
	require.False(t, freshRetentionInstallation(freshOwnerRolePair{account: &account, retention: &unavailable}, 1))
}
