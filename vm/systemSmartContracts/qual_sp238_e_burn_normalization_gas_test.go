package systemSmartContracts

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
)

// E.20.5, obligation O2 (SP2-38): the protected registration's own removal of
// the burn-for-all role (drwaRegistration.go L147-156, unsetBurnRoleGlobally)
// returning other than Ok - the "native burn normalization" refusal, untested
// before. Reached by gas: the unset's first step (getTokenInfoAfterInputChecks,
// esdt.go L1471) charges ESDTOperations. On the native fixture with that cost
// at 10 (every other cost of the fixture is zero): with 9 units the
// registration is refused with that cause and NOTHING of it remains - root,
// journal, outputs, accounts and logs unchanged; with 10 it registers
// (control). Component level; the installed path's disposition of a
// registration that runs out of gas is TestQualSP238ERegistrationOutOfGasIsAnOrdinaryDenial
// (process/drwa).
func TestQualSP238ETheRegistrationsBurnNormalizationOutOfGasRefusesItWhole(t *testing.T) {
	// The fixture's request is a fungible token's (its decimals and
	// properties); the other families' requests fail before the unset on this
	// fixture, and every family's installed path is O1's test
	// (factory/processing TestQualSP238EveryFamilyRegisteredByTransactionHasNoBurnForAllAnywhere).
	for _, family := range []string{core.FungibleESDT} {
		for _, gas := range []uint64{9, 10} {
			e, ctx, s, r, _, request := qualNativeRegistration(t)
			e.enableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub).AddActiveFlags(common.ESDTMetadataContinuousCleanupFlag, common.ESDTNFTCreateOnMultiShardFlag)
			e.gasCost.MetaChainSystemSCsCost.ESDTOperations = 10
			request.family = []byte(family)
			ctx.gasRemaining = gas
			root, err := s.RootHash()
			require.NoError(t, err)
			journal := s.JournalLen()
			err = e.registerDRWAToken(r, request)
			if gas == 10 {
				require.NoError(t, err, "%s: control, the unset's cost available", family)
				continue
			}
			require.ErrorContains(t, err, "native burn normalization", family)
			require.ErrorContains(t, err, "not enough gas", family)
			after, err := s.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after, "%s: nothing remains", family)
			require.Equal(t, journal, s.JournalLen(), family)
			require.Empty(t, ctx.storageUpdate, family)
			require.Empty(t, ctx.output, family)
			require.Empty(t, ctx.outputAccounts, family)
			require.Empty(t, ctx.logs, family)
		}
	}
}
