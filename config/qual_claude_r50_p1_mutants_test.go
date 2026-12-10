package config

import (
	"crypto/sha256"
	"math"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// TEST ONLY guard-mutation kills for the R50 P1 position-bounds and pinned
// profile-params reader. None of these numbers is a measured, selected or
// admitted profile value; they exercise the representation boundaries only.

func qualClaudeR50Decode(t *testing.T, raw string) (*DRWAProfileParams, error) {
	t.Helper()
	return DecodeDRWAProfileParams([]byte(raw), sha256.Sum256([]byte(raw)))
}

func qualClaudeR50Bounds(legs, keys string) string {
	return `{"params":{"p1_position_bounds":{"max_legs":` + legs + `,"max_keys":` + keys + `,"leaf_version":1}}}`
}

// The admitted range of each count is exactly [1, math.MaxInt].
func TestQualClaudeR50P1PositionBoundsRangeEdges(t *testing.T) {
	maxInt := strconv.FormatUint(math.MaxInt, 10)
	overInt := strconv.FormatUint(uint64(math.MaxInt)+1, 10)
	for _, tc := range []struct {
		name, legs, keys string
		want             DRWAP1PositionBounds
	}{
		{"one", "1", "1", DRWAP1PositionBounds{MaxLegs: 1, MaxKeys: 1, LeafVersion: core.AutoBalanceEnabled}},
		{"legs max int", maxInt, "2", DRWAP1PositionBounds{MaxLegs: math.MaxInt, MaxKeys: 2, LeafVersion: core.AutoBalanceEnabled}},
		{"keys max int", "2", maxInt, DRWAP1PositionBounds{MaxLegs: 2, MaxKeys: math.MaxInt, LeafVersion: core.AutoBalanceEnabled}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := qualClaudeR50Decode(t, qualClaudeR50Bounds(tc.legs, tc.keys))
			require.NoError(t, err)
			got, err := p.P1PositionBounds()
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
	for _, tc := range []struct{ name, legs, keys string }{
		{"legs over max int", overInt, "2"},
		{"keys over max int", "2", overInt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := qualClaudeR50Decode(t, qualClaudeR50Bounds(tc.legs, tc.keys))
			require.ErrorIs(t, err, ErrDRWAPositionBoundsUnavailable)
			require.Nil(t, p)
		})
	}
}

// Every consumed params member refuses a case alias of its exact name, so an
// alias can never stand in for, or hide beside, the pinned member.
func TestQualClaudeR50ParamsMemberAliases(t *testing.T) {
	for name, sample := range map[string]string{
		"maximum alias":         `{"params":{"MAX_GOVERNED_ACTION_LIFETIME":{"TEST":10}}}`,
		"holder alias":          `{"params":{"Holder_Writer_P2_C01":{"authority_request_bytes":1}}}`,
		"position alias":        `{"params":{"P1_Position_Bounds":{"max_legs":1,"max_keys":1,"leaf_version":0}}}`,
		"position alias beside": `{"params":{"p1_position_bounds":{"max_legs":1,"max_keys":1,"leaf_version":0},"P1_POSITION_BOUNDS":{}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			p, err := qualClaudeR50Decode(t, sample)
			require.ErrorIs(t, err, ErrDRWAProfileParams)
			require.Nil(t, p)
		})
	}
}

// Anything after the single top-level profile object is refused, including
// bytes that are not a valid JSON token.
func TestQualClaudeR50ProfileTrailingData(t *testing.T) {
	for name, sample := range map[string]string{
		"invalid trailing byte":  `{"params":{}} x`,
		"closing brace trailing": `{"params":{}}}`,
		"closing array trailing": `{"params":{}}]`,
	} {
		t.Run(name, func(t *testing.T) {
			p, err := qualClaudeR50Decode(t, sample)
			require.ErrorIs(t, err, ErrDRWAProfileParams)
			require.Nil(t, p)
		})
	}
}

// The P2/C01 shape is exactly the five measured dimensions; an additional
// member is refused rather than ignored.
func TestQualClaudeR50HolderWriterExactShape(t *testing.T) {
	p, err := qualClaudeR50Decode(t, `{"params":{"holder_writer_p2_c01":{"authority_request_bytes":1,"certificate_preimage_bytes":2,"wrapped_proof_bytes":3,"decision_body_bytes":4,"pending_final_envelope_bytes":5,"extra_bytes":6}}}`)
	require.ErrorIs(t, err, ErrDRWAProfileParams)
	require.Nil(t, p)
}

// A class name padded by any Unicode whitespace on either side is refused.
func TestQualClaudeR50ClassNamePadding(t *testing.T) {
	for name, class := range map[string]string{
		"trailing space": `TEST `,
		"leading tab":    `\tTEST`,
		"trailing nl":    `TEST\n`,
	} {
		t.Run(name, func(t *testing.T) {
			p, err := qualClaudeR50Decode(t, `{"params":{"min_timelock":{"`+class+`":2}}}`)
			require.ErrorIs(t, err, ErrDRWAProfileParams)
			require.Nil(t, p)
		})
	}
}

// A params value that carries no recorded profile identity matches nothing,
// not even the all-zero digest.
func TestQualClaudeR50ZeroIdentityMatchesNothing(t *testing.T) {
	var zero [32]byte
	require.False(t, (&DRWAProfileParams{}).MatchesProfileDigest(zero))
	require.False(t, (&DRWAProfileParams{}).MatchesProfileDigest([32]byte{1}))
}
