package config

import (
	"crypto/sha256"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// TEST ONLY configuration specimens. These numbers exercise representation;
// none is a measured or admitted position resource value.
func TestQualR50P1PositionBoundsProposalShape(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		version   core.TrieNodeVersion
	}{
		{"explicit legacy representation", `{"max_legs":3,"max_keys":7,"leaf_version":0}`, core.NotSpecified},
		{"explicit balanced representation", `{"max_legs":3,"max_keys":7,"leaf_version":1}`, core.AutoBalanceEnabled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := []byte(`{"params":{"p1_position_bounds":` + tc.raw + `}}`)
			p, err := DecodeDRWAProfileParams(profile, sha256.Sum256(profile))
			require.NoError(t, err)
			got, err := p.P1PositionBounds()
			require.NoError(t, err)
			require.Equal(t, DRWAP1PositionBounds{MaxLegs: 3, MaxKeys: 7, LeafVersion: tc.version}, got)
			got.MaxKeys = 0
			again, err := p.P1PositionBounds()
			require.NoError(t, err)
			require.Equal(t, 7, again.MaxKeys)
		})
	}
}

func TestQualR50P1PositionBoundsUnavailable(t *testing.T) {
	var none *DRWAProfileParams
	_, err := none.P1PositionBounds()
	require.ErrorIs(t, err, ErrDRWAPositionBoundsUnavailable)
	raw := []byte(`{"params":{"min_timelock":{"TEST":5}}}`)
	p, err := DecodeDRWAProfileParams(raw, sha256.Sum256(raw))
	require.NoError(t, err)
	got, err := p.P1PositionBounds()
	require.ErrorIs(t, err, ErrDRWAPositionBoundsUnavailable)
	require.Zero(t, got)
}

func TestQualR50P1PositionBoundsInvalidProposal(t *testing.T) {
	for _, raw := range []string{
		`null`, `{}`, `{"max_legs":1,"max_keys":2}`,
		`{"max_legs":1,"max_keys":2,"leaf_version":null}`,
		`{"max_legs":0,"max_keys":2,"leaf_version":0}`,
		`{"max_legs":1,"max_keys":0,"leaf_version":0}`,
		`{"max_legs":18446744073709551615,"max_keys":2,"leaf_version":0}`,
		`{"max_legs":1,"max_keys":18446744073709551615,"leaf_version":0}`,
		`{"max_legs":-1,"max_keys":2,"leaf_version":0}`,
		`{"max_legs":1,"max_keys":"2","leaf_version":0}`,
		`{"max_legs":1,"max_keys":2,"leaf_version":"0"}`,
		`{"max_legs":1,"max_keys":2,"leaf_version":9}`,
		`{"max_legs":1,"max_legs":2,"max_keys":2,"leaf_version":0}`,
		`{"MAX_LEGS":1,"max_keys":2,"leaf_version":0}`,
		`{"max_legs":1,"max_keys":2,"leaf_version":0,"extra":1}`,
	} {
		t.Run(raw, func(t *testing.T) {
			profile := []byte(`{"params":{"p1_position_bounds":` + raw + `}}`)
			p, err := DecodeDRWAProfileParams(profile, sha256.Sum256(profile))
			require.ErrorIs(t, err, ErrDRWAPositionBoundsUnavailable)
			require.Nil(t, p)
		})
	}
}
