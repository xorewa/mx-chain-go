package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// DEFECTS 76, end to end through processor V2 on both sides: a readiness of
// the MAXIMUM configuration - a 17-character token, the longest family
// (DynamicSemiFungibleESDT, 23 bytes), the real 32-byte network domain (the
// world's deployment identity) - on the installed path, under the class's
// price SET in the node's schedule (qualSP238EAdminFlow, DEFECTS 78's flow:
// the driver's opening and its native refund, six legs of Destination +
// Success, each answer read with exactly Success consumed and no penalty, each
// Acknowledge charging exactly Completion, the readiness established). The
// work METERED for this configuration is the price, entry by entry, and every
// other configuration's is at most it
// (process/drwa TestQualSP238TheAdminEffectPriceIsTheMaximumOfEveryInput); here
// the charged amounts are each priced entry.

const qualSP238EMaximumToken = "ABCDEFGHIJ-0a1b2c"

func TestQualSP238AMaximumAdminReadinessIsFundedAndAppliesUnderTheMaximumPrice(t *testing.T) {
	require.Len(t, qualSP238EMaximumToken, 17)
	require.Len(t, core.DynamicSFTESDT, 23)
	qualSP238EAdminFlow(t, qualSP238EMaximumToken, core.DynamicSFTESDT,
		drwa.CarrierPrice{Source: 35442150, Destination: 9406350, Success: 536350, Refund: 0, Completion: 10810750})
}

// Under 529c70b6af's price - below the maximum configuration's work in every
// entry but Refund - the same readiness is NOT refused and does not fail: the
// destination charges its retained work limit whatever the work, the reader
// its retained Success, the Acknowledge its retained Completion. The
// under-pricing is silent, which is why the class is priced at the maximum.
func TestQualSP238AMaximumAdminReadinessUnderThePreviousPrice(t *testing.T) {
	qualSP238EAdminFlow(t, qualSP238EMaximumToken, core.DynamicSFTESDT,
		drwa.CarrierPrice{Source: 33863650, Destination: 8818550, Success: 533350, Refund: 0, Completion: 10675750})
}
