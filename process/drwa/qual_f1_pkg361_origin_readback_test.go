package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// The native owner exposes the exact persisted supply record, not a new
// manager, authority source, or handover authorization.
func TestQualF1Pkg361OriginReadback(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp236New(t, family)
			root, err := w.db.RootHash()
			require.NoError(t, err)
			root = bytes.Clone(root)
			journal := w.db.JournalLen()
			expectedKey, _ := qualSetupKeys()
			expectedRaw := bytes.Clone(w.supplyRecord())
			key, raw, err := w.supply.SupplyOriginRecord(w.token)
			require.NoError(t, err)
			require.Equal(t, expectedKey, key)
			require.Equal(t, expectedRaw, raw)
			record, err := w.supply.records.decodeSupplyRecord(raw)
			require.NoError(t, err)
			require.Equal(t, w.token, record.token)
			require.Equal(t, family, record.family)
			require.Equal(t, w.origin, record.origin)
			require.Equal(t, w.shard, record.originShard)
			require.Zero(t, record.accounting.cumulativeIssued.Sign())
			require.Zero(t, record.accounting.liveSupply.Sign())
			require.Zero(t, record.accounting.nextSupplyNonce)
			// Readback values belong to the caller, not the account store.
			key[0] ^= 1
			raw[0] ^= 1
			key, raw, err = w.supply.SupplyOriginRecord(w.token)
			require.NoError(t, err)
			require.Equal(t, expectedKey, key)
			require.Equal(t, expectedRaw, raw)
			after, err := w.db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, w.db.JournalLen())
		})
	}
}
