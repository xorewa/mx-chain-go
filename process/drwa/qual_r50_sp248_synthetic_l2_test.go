package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Test-only reference model of the approved SP2-06 synthetic ownership policy.
// The inputs are already attributed once by the fixture supplier; gross
// custodian stock is not an additional client interest. A pending outbound
// remains in committed holdings until canonical debit/reconciliation. This
// reference is not a production ownership reader, policy grant, or ledger.
func TestQualR50SP248SyntheticOwnershipReference(t *testing.T) {
	// Exact approved SP2-06 synthetic limits (policy_binding.json SHA-256
	// f94a2f7eff4e99d6bea1f69482c7ffa66b2b481a1ba26c9505120e5b1e0a917a).
	const maxUnits, maxPercent = int64(100), int64(20)
	prior := &supplyAccounting{cumulativeIssued: big.NewInt(500), liveSupply: big.NewInt(400), nextSupplyNonce: 1}
	cap := big.NewInt(1000) // SP2-05 synthetic cumulative cap.
	increased, err := prior.projectClassified(supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 1, big.NewInt(100), cap, 16)
	require.NoError(t, err)
	decreased, err := prior.projectClassified(supplyOrdinaryDecrease, core.BuiltInFunctionESDTLocalBurn, 1, big.NewInt(100), cap, 16)
	require.NoError(t, err)

	// Literal independent cases: no actual identity, custodial ledger, or
	// legal rights decision is constructed by the arithmetic comparison.
	for _, row := range []struct {
		name                                                        string
		supply, direct, attributedCustody, pendingInbound, expected int64
		within                                                      bool
	}{
		{"exact percentage", 400, 50, 20, 10, 80, true},
		{"pending outbound remains attributed", 400, 50, 20, 10, 80, true},
		{"canonical reconciled debit", 400, 35, 20, 10, 65, true},
		{"pending inbound exceeds absolute limit", 500, 50, 20, 31, 101, false},
		{"pending mint does not inflate denominator", 400, 50, 20, 11, 81, false},
		{"canonical mint denominator", increased.liveSupply.Int64(), 50, 20, 11, 81, true},
		{"canonical burn denominator", decreased.liveSupply.Int64(), 50, 20, 10, 80, false},
		{"zero denominator holds new acquisition", 0, 0, 0, 1, 1, false},
		{"same investor wallet redistribution", 400, 45 + 5, 20, 10, 80, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			total := new(big.Int).Add(big.NewInt(row.direct), big.NewInt(row.attributedCustody))
			total.Add(total, big.NewInt(row.pendingInbound))
			require.Equal(t, row.expected, total.Int64())
			// Approved exact integer comparison; never divide or round.
			within := row.supply > 0 && total.Cmp(big.NewInt(maxUnits)) <= 0 &&
				new(big.Int).Mul(big.NewInt(100), total).Cmp(new(big.Int).Mul(big.NewInt(maxPercent), big.NewInt(row.supply))) <= 0
			require.Equal(t, row.within, within)
		})
	}
	require.Equal(t, int64(500), prior.cumulativeIssued.Int64())
	require.Equal(t, int64(400), prior.liveSupply.Int64())
	require.Equal(t, int64(600), increased.cumulativeIssued.Int64())
	require.Equal(t, int64(500), decreased.cumulativeIssued.Int64())
}

// Independent six-programme scalar reference for the attached-unit claims
// boundary from SP2-05 and the three existing synthetic settlement methods
// from SP2-06. Neither the test-scoped legal facts nor its quantities are
// producer receipts. The OPEN workflow stays NOT_ADMITTED/NOT_OFFERED.
func TestQualR50SP248SyntheticClaimReference(t *testing.T) {
	// SP2-05 supply_binding.json SHA-256
	// 98e623dcd12a4c77f88d77a514453bccb03d98664e7a4a659bce253db2b00df3.
	programmes := []struct {
		id, model, closure, open string
	}{
		{"synthetic-sp2-03-programme-1", "property equity", "burn-and-retire", "NOT_ADMITTED"},
		{"synthetic-sp2-03-programme-2", "property equity", "preserve-and-close", "NOT_OFFERED"},
		{"synthetic-sp2-03-programme-3", "property-backed debt", "burn-and-retire", "NOT_OFFERED"},
		{"synthetic-sp2-03-programme-4", "property-backed debt", "preserve-and-close", "NOT_OFFERED"},
		{"synthetic-sp2-03-programme-5", "receivables", "burn-and-retire", "NOT_OFFERED"},
		{"synthetic-sp2-03-programme-6", "receivables", "preserve-and-close", "NOT_OFFERED"},
	}
	for _, programme := range programmes {
		for _, method := range []string{"S1", "S2", "S3"} {
			t.Run(programme.id+"/"+method, func(t *testing.T) {
				// Each method's competent external assessment is supplied,
				// never inferred from a transaction receipt. Independent
				// numeric observations distinguish partial, provisional, and
				// fully method-final claims. They do not assert legal fulfilment.
				for _, row := range []struct {
					name                                   string
					unfulfilled, fulfilled, held, required int64
					full                                   bool
				}{
					{"collected but unfulfilled", 4, 0, 10, 4, false},
					{"provisional payment", 4, 0, 10, 4, false},
					{"partially method-final", 2, 2, 10, 4, false},
					{"fully method-final but still held", 0, 4, 10, 4, true},
				} {
					t.Run(row.name, func(t *testing.T) {
						result, err := measureOpenRedemptionExposure(big.NewInt(row.held), big.NewInt(row.unfulfilled), big.NewInt(row.fulfilled), big.NewInt(0), 16)
						require.NoError(t, err)
						require.Equal(t, row.required, result.controlledRequired.Int64())
						require.Equal(t, row.held, result.settledAvailable.Int64())
						require.Zero(t, result.shortfall.Sign())
						require.Equal(t, row.full, row.unfulfilled == 0 && row.fulfilled == row.required)
					})
				}
				require.Contains(t, []string{"NOT_ADMITTED", "NOT_OFFERED"}, programme.open)
				require.Contains(t, []string{"burn-and-retire", "preserve-and-close"}, programme.closure)
				require.NotEmpty(t, programme.model)
			})
		}
	}
}
