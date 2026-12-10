package drwa

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func qualHAHoldings() (syntheticHoldingsCoordinate, syntheticHoldingsSnapshot) {
	p, subject := "synthetic-sp2-03-programme-1", "synthetic-investor"
	c := syntheticHoldingsCoordinate{p, subject, 1, 2, 3, 100}
	s := syntheticHoldingsSnapshot{programme: p, subject: subject, policyVersion: 1, recordVersion: 2, supplyVersion: 3, at: 100, canonicalSupply: big.NewInt(100), reconciled: true}
	return c, s
}

func TestQualR24SP248HARefusals(t *testing.T) {
	for _, test := range []struct {
		id     string
		change func(*syntheticHoldingsCoordinate, *syntheticHoldingsSnapshot)
	}{
		{"HA02", func(c *syntheticHoldingsCoordinate, s *syntheticHoldingsSnapshot) { c.subject, s.subject = "", "" }},
		{"HA03", func(c *syntheticHoldingsCoordinate, s *syntheticHoldingsSnapshot) {
			c.policyVersion, s.policyVersion = 0, 0
		}},
		{"HA04", func(c *syntheticHoldingsCoordinate, s *syntheticHoldingsSnapshot) {
			c.recordVersion, s.recordVersion = 0, 0
		}},
		{"HA05", func(c *syntheticHoldingsCoordinate, s *syntheticHoldingsSnapshot) {
			c.supplyVersion, s.supplyVersion = 0, 0
		}},
		{"HA08", func(_ *syntheticHoldingsCoordinate, s *syntheticHoldingsSnapshot) {
			s.canonicalSupply = big.NewInt(256)
		}},
		{"HA09", func(_ *syntheticHoldingsCoordinate, s *syntheticHoldingsSnapshot) { s.canonicalSupply = big.NewInt(0) }},
	} {
		t.Run(test.id, func(t *testing.T) {
			c, s := qualHAHoldings()
			test.change(&c, &s)
			got, err := assessSyntheticHoldings(c, s, 1, 1)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Nil(t, got)
		})
	}
	c, s := qualHAHoldings()
	got, err := assessSyntheticHoldings(c, s, 0, 1)
	require.ErrorIs(t, err, errSupplyAccounting, "HA10")
	require.Nil(t, got)
	s.interests = []syntheticHoldingInterest{{"one", c.subject, big.NewInt(1)}, {"two", c.subject, big.NewInt(2)}}
	got, err = assessSyntheticHoldings(c, s, 1, 1)
	require.ErrorIs(t, err, errSupplyAccounting, "HA11")
	require.Nil(t, got)
	got, err = assessSyntheticHoldings(c, s, 2, 1)
	require.NoError(t, err, "HA12")
	require.Equal(t, big.NewInt(3), got)
	for _, test := range []struct {
		id     string
		change func(*syntheticHoldingsSnapshot)
	}{
		{"HA13", func(s *syntheticHoldingsSnapshot) { s.interests[0].identity = "" }},
		{"HA14_HA18", func(s *syntheticHoldingsSnapshot) { s.interests[1].identity = s.interests[0].identity }},
		{"HA16", func(s *syntheticHoldingsSnapshot) { s.interests[0].quantity = big.NewInt(-1) }},
	} {
		t.Run(test.id, func(t *testing.T) {
			bad := s
			bad.interests = append([]syntheticHoldingInterest(nil), s.interests...)
			test.change(&bad)
			got, err := assessSyntheticHoldings(c, bad, 2, 1)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Nil(t, got)
		})
	}
	s.canonicalSupply = big.NewInt(255)
	s.interests = []syntheticHoldingInterest{{"one", c.subject, big.NewInt(200)}, {"two", c.subject, big.NewInt(100)}}
	got, err = assessSyntheticHoldings(c, s, 2, 1)
	require.ErrorIs(t, err, errSupplyAccounting, "HA19")
	require.Nil(t, got, "unrepresentable totals are not returned as an assessment")
	s.canonicalSupply = big.NewInt(500)
	s.interests = []syntheticHoldingInterest{{"one", c.subject, big.NewInt(100)}}
	got, err = assessSyntheticHoldings(c, s, 1, 2)
	require.NoError(t, err, "HA20_HA21")
	require.Equal(t, big.NewInt(100), got)
}
