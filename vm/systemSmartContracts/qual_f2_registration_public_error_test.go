package systemSmartContracts

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualF2RegistrationConfigRefusalKeepsNativeOutcome(t *testing.T) {
	// Synthetic decoder error, not a real protected record or diagnostic.
	cause := errors.New("fixture configuration read failed")
	e, ctx, store, _, _, request := qualNativeRegistration(t)
	f := qualCommittedIntent(t, store, request)
	owner, verifier := qualEndpointAdmission(t, e, &f, store)
	input := qualEndpointInput(e, f, request)
	ctx.blockChainHook = &mock.BlockChainHookStub{
		GetStorageDataCalled: func(_, _ []byte) ([]byte, uint32, error) {
			return []byte("fixture"), 0, nil
		},
	}
	original := e.marshalizer
	e.marshalizer = &marshallerMock.MarshalizerStub{
		MarshalCalled: original.Marshal,
		UnmarshalCalled: func(value interface{}, data []byte) error {
			if _, ok := value.(*ESDTConfig); ok {
				return cause
			}
			return original.Unmarshal(value, data)
		},
	}
	root, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()
	gas := ctx.GasLeft()
	code := e.ExecuteDRWARegistration(input, &vm.DRWARegistrationRequest{
		Owner: owner, Issuer: request.issuer, Manager: request.manager, Name: request.name,
		Ticker: request.ticker, Family: request.family, Profile: f.profile, Decimals: request.decimals,
	})
	require.Equal(t, vmcommon.UserError, code)
	require.Equal(t, "DRWA registration refused", ctx.GetReturnMessage())
	require.Zero(t, verifier.calls)
	require.Equal(t, journal, store.JournalLen())
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)

	// The unchanged ordinary issue fee check charges the same native gas and
	// returns its original diagnostic, rather than a DRWA refusal.
	charged := gas - ctx.GasLeft()
	ctx.returnMessage = ""
	ctx.SetGasProvided(gas)
	feeInput := *input
	feeInput.Function = "issue"
	feeInput.Arguments = [][]byte{request.name}
	require.Equal(t, code, e.checkBasicCreateArguments(&feeInput))
	require.Equal(t, cause.Error(), ctx.GetReturnMessage())
	require.Equal(t, charged, gas-ctx.GasLeft())
}
