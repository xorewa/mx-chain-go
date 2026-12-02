package systemSmartContracts

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
)

// qualSP238QuotingOwner is the endpoint's authenticated owner with a carrier
// gas quote (vm.DRWARegistrationCarrierGas), as the lease's call owner has.
type qualSP238QuotingOwner struct {
	drwaAuthenticatedRegistrationOwner
	gas   uint64
	err   error
	asked int
}

func (o *qualSP238QuotingOwner) DRWARegistrationCarrierGas() (uint64, error) {
	o.asked++
	return o.gas, o.err
}

// SP2-38 (DEFECTS 24a): the endpoint refuses, as a user error and before the
// creator runs, a registration whose gas left after the native issue gas does
// not cover the carriers' quote, and one whose owner cannot quote; a quote
// the call covers changes nothing of the registration.
func TestQualSP238EndpointRefusesAnUnderfundedRegistrationBeforeTheCreator(t *testing.T) {
	run := func(gas uint64, quoteErr error) (vmcommon.ReturnCode, error, *qualSP238QuotingOwner, *esdt, []byte) {
		e, context, s, _, _, request := qualNativeRegistration(t)
		request.family, request.properties = []byte(core.FungibleESDT), nil
		f := qualCommittedIntent(t, s, request)
		admit, _ := qualEndpointAdmission(t, e, &f, s)
		owner := &qualSP238QuotingOwner{drwaAuthenticatedRegistrationOwner: admit, gas: gas, err: quoteErr}
		before, err := s.RootHash()
		require.NoError(t, err)
		journal, gasBefore := s.JournalLen(), context.GasLeft()
		code, err := e.registerDRWATokenEndpoint(owner, qualEndpointInput(e, f, request), request, f.profile)
		if code != vmcommon.Ok {
			after, rootErr := s.RootHash()
			require.NoError(t, rootErr)
			require.Equal(t, before, after)
			require.Equal(t, journal, s.JournalLen())
			require.Equal(t, gasBefore-e.gasCost.MetaChainSystemSCsCost.ESDTIssue, context.GasLeft(), "the read-only quote is not charged")
		}
		return code, err, owner, e, f.id
	}
	code, err, owner, _, _ := run(0, nil)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, 1, owner.asked)

	code, err, owner, e, _ := run(^uint64(0), nil)
	require.ErrorIs(t, err, errInvalidDRWARegistration)
	require.ErrorIs(t, err, vm.ErrNotEnoughGas)
	require.EqualError(t, err, "invalid DRWA native creation: not enough gas")
	require.Equal(t, vmcommon.UserError, code)
	require.Equal(t, 1, owner.asked)
	context := e.eei.(*vmContext)
	require.Empty(t, context.storageUpdate, "the creator did not run")
	require.Empty(t, context.outputAccounts)

	code, err, _, e, _ = run(0, errors.New("no quote"))
	require.ErrorIs(t, err, errInvalidDRWARegistration)
	require.Equal(t, vmcommon.UserError, code)
	require.Empty(t, e.eei.(*vmContext).storageUpdate)

	// The native token flag off: no regulated registration either.
	e, _, s, _, _, request := qualNativeRegistration(t)
	request.family, request.properties = []byte(core.FungibleESDT), nil
	f := qualCommittedIntent(t, s, request)
	admit, _ := qualEndpointAdmission(t, e, &f, s)
	input := qualEndpointInput(e, f, request)
	e.enableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.MetaESDTSetFlag, common.DynamicESDTFlag)
	code, err = e.registerDRWATokenEndpoint(admit, input, request, f.profile)
	require.ErrorIs(t, err, errInvalidDRWARegistration)
	require.Equal(t, vmcommon.UserError, code)
	require.Empty(t, e.eei.(*vmContext).storageUpdate)
}
