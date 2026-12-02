package systemSmartContracts

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
)

// The native creation's refusals of the creation's own arguments are asked
// before the creator enters the journal: each is a user error with its exact
// message, the carriers are not quoted, nothing is written and only the
// native issue gas is charged (owner decision 77, rule A).
func TestQualF6EndpointRefusesTheCreatorsArgumentRefusalsBeforeTheCreator(t *testing.T) {
	for _, c := range []struct {
		name    string
		change  func(*drwaTokenCreation)
		egld    bool
		message string
		cause   error
	}{
		{"decimals above the native bound", func(r *drwaTokenCreation) { r.decimals = maxNumberOfDecimals + 1 }, false,
			"invalid DRWA native creation: invalid number of decimals", vm.ErrInvalidNumberOfDecimals},
		{"name not human readable", func(r *drwaTokenCreation) { r.name = []byte("Regulated Token") }, false,
			"invalid DRWA native creation: token name is not human readable", vm.ErrTokenNameNotHumanReadable},
		{"ticker not valid", func(r *drwaTokenCreation) { r.ticker = []byte("tok1") }, false,
			"invalid DRWA native creation: ticker name is not valid", vm.ErrTickerNameNotValid},
		{"EGLD ticker under the native flag", func(r *drwaTokenCreation) { r.ticker = []byte(eGLD) }, true,
			"invalid DRWA native creation: token identifier could not be created", vm.ErrCouldNotCreateNewTokenIdentifier},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, context, s, _, _, request := qualNativeRegistration(t)
			request.family, request.properties = []byte(core.FungibleESDT), nil
			f := qualCommittedIntent(t, s, request)
			admit, _ := qualEndpointAdmission(t, e, &f, s)
			owner := &qualSP238QuotingOwner{drwaAuthenticatedRegistrationOwner: admit}
			input := qualEndpointInput(e, f, request)
			if c.egld {
				flags, ok := e.enableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
				require.True(t, ok)
				flags.AddActiveFlags(common.EGLDInESDTMultiTransferFlag)
			}
			c.change(&request)
			before, err := s.RootHash()
			require.NoError(t, err)
			journal, gas := s.JournalLen(), context.GasLeft()

			code, err := e.registerDRWATokenEndpoint(owner, input, request, f.profile)
			require.Equal(t, vmcommon.UserError, code)
			require.ErrorIs(t, err, errInvalidDRWARegistration)
			require.ErrorIs(t, err, c.cause)
			require.EqualError(t, err, c.message)
			require.Zero(t, owner.asked, "refused before the carriers' quote")
			after, err := s.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, s.JournalLen())
			require.Empty(t, context.storageUpdate, "the creator did not run")
			require.Empty(t, context.outputAccounts)
			require.Equal(t, gas-e.gasCost.MetaChainSystemSCsCost.ESDTIssue, context.GasLeft(), "only the native issue gas")
		})
	}
}

// The check itself: the native bounds and the EGLD ticker only under its flag.
func TestQualF6CreationArgumentsAtTheNativeBounds(t *testing.T) {
	e, _, _, _, _, request := qualNativeRegistration(t)
	e.enableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	valid := request
	valid.decimals = maxNumberOfDecimals
	require.NoError(t, e.drwaCreationArgumentsError(valid))
	valid.decimals = minNumberOfDecimals
	require.NoError(t, e.drwaCreationArgumentsError(valid))
	valid.ticker = []byte(eGLD)
	require.NoError(t, e.drwaCreationArgumentsError(valid), "EGLD is refused only under the native flag")
	e.enableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.EGLDInESDTMultiTransferFlag)
	require.ErrorIs(t, e.drwaCreationArgumentsError(valid), vm.ErrCouldNotCreateNewTokenIdentifier)
	valid.ticker = []byte("AB")
	require.ErrorIs(t, e.drwaCreationArgumentsError(valid), vm.ErrTickerNameNotValid, "below the native ticker length")
	valid.ticker = []byte("ABCDEFGHIJK")
	require.ErrorIs(t, e.drwaCreationArgumentsError(valid), vm.ErrTickerNameNotValid, "above the native ticker length")
}
