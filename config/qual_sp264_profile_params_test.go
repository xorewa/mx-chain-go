package config

import (
	"crypto/sha256"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func qualSP264DecodeParams(t *testing.T, raw string) (*DRWAProfileParams, error) {
	t.Helper()
	return DecodeDRWAProfileParams([]byte(raw), sha256.Sum256([]byte(raw)))
}

func TestQualSP264SelectedProfileParams(t *testing.T) {
	raw, err := os.ReadFile("testdata/drwa-sp264-synthetic-params.json")
	require.NoError(t, err)
	pin := sha256.Sum256(raw)
	p, err := DecodeDRWAProfileParams(raw, pin)
	require.NoError(t, err)
	require.True(t, p.MatchesProfileDigest(pin))
	for k, want := range map[string]uint64{
		"RECOVER_PROGRAM_OPERATIONAL_AUTHORITY":                   60000,
		"RECOVER_PROGRAM_OPERATIONAL_AUTHORITY_HIGH_IMPACT":       120000,
		"RECOVER_PROGRAM_ADMINISTRATION_AUTHORITY":                180000,
		"RECOVER_PROGRAM_RECOVERY_AUTHORITY":                      180000,
		"RECOVER_PROGRAM_ADMINISTRATION_AND_RECOVERY_AUTHORITIES": 180000,
	} {
		v, ok := p.MinTimelockMS(k)
		require.True(t, ok)
		require.Equal(t, want, v)
		_, ok = p.MaxLifetimeMS(k)
		require.False(t, ok, "a selected minimum does not supply a maximum")
	}
	_, ok := p.MinTimelockMS("REQUALIFY_CEB")
	require.False(t, ok, "R07 does not select P07 minima")
	b, ok := p.HolderWriterP2C01()
	require.True(t, ok)
	require.Equal(t, DRWAHolderWriterP2C01Bounds{371, 655, 486, 162, 353}, b)
	b.AuthorityRequestBytes = 1
	again, ok := p.HolderWriterP2C01()
	require.True(t, ok)
	require.Equal(t, uint64(371), again.AuthorityRequestBytes)
	require.False(t, p.MatchesProfileDigest([32]byte{1}))
	_, err = DecodeDRWAProfileParams(raw, [32]byte{})
	require.ErrorIs(t, err, ErrDRWAProfileParams)
	_, err = DecodeDRWAProfileParams(raw, [32]byte{1})
	require.ErrorIs(t, err, ErrDRWAProfileParams)
}

func TestQualSP264ProfileParamsOptionalAndTyped(t *testing.T) {
	p, err := qualSP264DecodeParams(t, `{"other":1}`)
	require.NoError(t, err)
	require.Nil(t, p)
	require.False(t, p.MatchesProfileDigest([32]byte{}))
	_, ok := p.MinTimelockMS("TEST")
	require.False(t, ok)
	_, ok = p.MaxLifetimeMS("TEST")
	require.False(t, ok)
	_, ok = p.HolderWriterP2C01()
	require.False(t, ok)
	p, err = qualSP264DecodeParams(t, `{"params":{"min_timelock":{"TEST":5},"max_governed_action_lifetime":{"TEST":10},"unconsumed":7}}`)
	require.NoError(t, err)
	minimum, ok := p.MinTimelockMS("TEST")
	require.True(t, ok)
	require.Equal(t, uint64(5), minimum)
	maximum, ok := p.MaxLifetimeMS("TEST")
	require.True(t, ok)
	require.Equal(t, uint64(10), maximum)
	_, ok = p.HolderWriterP2C01()
	require.False(t, ok)
	p, err = qualSP264DecodeParams(t, `{"params":{}}`)
	require.NoError(t, err)
	_, ok = p.MinTimelockMS("TEST")
	require.False(t, ok)
	_, ok = p.MaxLifetimeMS("TEST")
	require.False(t, ok)
}

func TestQualSP264ProfileParamsSchema(t *testing.T) {
	for name, sample := range map[string]string{
		"not object":           `[]`,
		"trailing object":      `{} {}`,
		"incomplete object":    `{"params":{}`,
		"incomplete value":     `{"params":`,
		"duplicate":            `{"params":{},"params":{}}`,
		"alias":                `{"Params":{}}`,
		"null params":          `{"params":null}`,
		"duration key alias":   `{"params":{"MIN_TIMELOCK":{}}}`,
		"minimum not object":   `{"params":{"min_timelock":[]}}`,
		"maximum not object":   `{"params":{"max_governed_action_lifetime":[]}}`,
		"null duration":        `{"params":{"min_timelock":{"TEST":null}}}`,
		"duration not numeric": `{"params":{"min_timelock":{"TEST":"5"}}}`,
		"zero duration":        `{"params":{"min_timelock":{"TEST":0}}}`,
		"blank class":          `{"params":{"min_timelock":{"":2}}}`,
		"class whitespace":     `{"params":{"min_timelock":{" TEST":2}}}`,
		"maximum ordering":     `{"params":{"min_timelock":{"TEST":5},"max_governed_action_lifetime":{"TEST":5}}}`,
		"holder partial":       `{"params":{"holder_writer_p2_c01":{"authority_request_bytes":371}}}`,
		"holder null":          `{"params":{"holder_writer_p2_c01":null}}`,
		"holder zero":          `{"params":{"holder_writer_p2_c01":{"authority_request_bytes":0,"certificate_preimage_bytes":655,"wrapped_proof_bytes":486,"decision_body_bytes":162,"pending_final_envelope_bytes":353}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			p, err := qualSP264DecodeParams(t, sample)
			require.ErrorIs(t, err, ErrDRWAProfileParams)
			require.Nil(t, p)
		})
	}
}
