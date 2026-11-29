package systemSmartContracts

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-38: the contract's registration entry, the one the system VM enters for
// the regulated registration. On the endpoint's fixture (real store, real
// registration owner with a fixture verifier): the request the node derived
// becomes the creation, the endpoint runs it, and a refusal is the endpoint's
// code with its message.
func TestQualSP238ContractRegistrationEntry(t *testing.T) {
	var _ vm.DRWARegistrationContract = (*esdt)(nil)
	for _, family := range []string{core.FungibleESDT, core.SemiFungibleESDT, core.DynamicMetaESDT} {
		e, _, s, _, _, request := qualNativeRegistration(t)
		request.family, request.properties = []byte(family), nil
		f := qualCommittedIntent(t, s, request)
		admit, verifier := qualEndpointAdmission(t, e, &f, s)
		input := qualEndpointInput(e, f, request)
		node := &vm.DRWARegistrationRequest{Owner: admit, Issuer: request.issuer, Manager: request.manager, Name: request.name,
			Ticker: request.ticker, Family: request.family, Decimals: request.decimals, Profile: f.profile}
		require.Equal(t, vmcommon.Ok, e.ExecuteDRWARegistration(input, node), family)
		require.Equal(t, 8, verifier.calls, family)
		_, pending, err := f.boundary.Commit()
		require.NoError(t, err)
		require.Len(t, pending, 1)
		native := &ESDTDataV2{}
		require.NoError(t, e.marshalizer.Unmarshal(native, qualNativeRegistrationValue(t, s, core.ESDTSCAddress, pending[0].ReturnData[0])))
		require.Equal(t, request.manager, native.OwnerAddress, "the manager of the node's request")
		require.Equal(t, family, string(native.TokenType))
	}

	refusal := func(change func(*vmcommon.ContractCallInput, *vm.DRWARegistrationRequest)) (vmcommon.ReturnCode, string, int) {
		e, ctx, s, _, _, request := qualNativeRegistration(t)
		request.properties = nil
		f := qualCommittedIntent(t, s, request)
		admit, verifier := qualEndpointAdmission(t, e, &f, s)
		input := qualEndpointInput(e, f, request)
		node := &vm.DRWARegistrationRequest{Owner: admit, Issuer: request.issuer, Manager: request.manager, Name: request.name,
			Ticker: request.ticker, Family: request.family, Decimals: request.decimals, Profile: f.profile}
		change(input, node)
		code := e.ExecuteDRWARegistration(input, node)
		_, pending, err := f.boundary.Commit()
		require.NoError(t, err)
		require.Empty(t, pending, "a refused registration leaves no output")
		return code, ctx.returnMessage, verifier.calls
	}
	code, message, calls := refusal(func(i *vmcommon.ContractCallInput, _ *vm.DRWARegistrationRequest) {
		i.CallValue.Sub(i.CallValue, big.NewInt(1))
	})
	require.Equal(t, vmcommon.OutOfFunds, code, "the native issuing fee, exactly")
	require.Zero(t, calls)
	code, message, calls = refusal(func(_ *vmcommon.ContractCallInput, r *vm.DRWARegistrationRequest) { r.Manager = make([]byte, 32) })
	require.Equal(t, vmcommon.UserError, code, "another manager than the owner's")
	require.NotEmpty(t, message)
	code, message, _ = refusal(func(_ *vmcommon.ContractCallInput, r *vm.DRWARegistrationRequest) { r.Issuer = make([]byte, 32) })
	require.Equal(t, vmcommon.UserError, code, "an issuer who is not the caller")
	require.Equal(t, errInvalidDRWARegistration.Error(), message)
	code, _, _ = refusal(func(_ *vmcommon.ContractCallInput, r *vm.DRWARegistrationRequest) { r.Family = []byte("NotAFamily") })
	require.Equal(t, vmcommon.UserError, code)
	code, _, _ = refusal(func(_ *vmcommon.ContractCallInput, r *vm.DRWARegistrationRequest) {
		r.Profile = []byte("another profile")
	})
	require.Equal(t, vmcommon.UserError, code)
	code, message, calls = refusal(func(_ *vmcommon.ContractCallInput, r *vm.DRWARegistrationRequest) { r.Owner = nil })
	require.Equal(t, vmcommon.UserError, code)
	require.Equal(t, errInvalidDRWARegistration.Error(), message)
	require.Zero(t, calls)

	e, ctx, _, _, _, _ := qualNativeRegistration(t)
	require.Equal(t, vmcommon.UserError, e.ExecuteDRWARegistration(nil, &vm.DRWARegistrationRequest{}))
	require.Equal(t, vmcommon.UserError, e.ExecuteDRWARegistration(&vmcommon.ContractCallInput{}, nil))
	require.Equal(t, errInvalidDRWARegistration.Error(), ctx.returnMessage[len(ctx.returnMessage)-len(errInvalidDRWARegistration.Error()):])
}
