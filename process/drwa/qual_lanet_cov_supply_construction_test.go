package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Lane T coverage (Contract §6), round 2, item 4: the four statements of
// newSupplyNativeOperation (supplyNativeOperation.go L44–89) that no input
// reaches on 11a2f259ab, shown, not excluded (owner entry 79 answer 16).
//
//   - L61 (fail returns the guard's observed error) and L83–85 (a guard error
//     after construction): the guard records an error only from an account
//     read (routeNativeGuard.observe via routeNativeAccounts.wrap). This test
//     shows that constructing the operation, for each of the five admitted
//     functions, makes NO account read: every read fails here, and none is
//     attempted. So the guard holds no error at either point.
//   - L76–78 (the function is absent from the container) and L80–82 (it is not
//     a DRWA supply-gated builtin): the name switch (L45–49) admits exactly the
//     five functions that the pinned vm-common fork 65fdfdd8ff11 registers in
//     its container, and each implements ProcessBuiltinFunctionWithDRWASupplyGate
//     (builtInFunctions/esdtSupplyGate.go L87–99). This test shows each of the
//     five is constructed, so neither refusal is reached with the pinned fork.
//
// The function has no non-test caller in the node.

type lanetCovReadRecorder struct {
	vmcommon.AccountsAdapter
	reads int
}

func (a *lanetCovReadRecorder) LoadAccount([]byte) (vmcommon.AccountHandler, error) {
	a.reads++
	return nil, errors.New("lanet-cov: read refused")
}
func (a *lanetCovReadRecorder) GetExistingAccount([]byte) (vmcommon.AccountHandler, error) {
	a.reads++
	return nil, errors.New("lanet-cov: read refused")
}

func TestQualLanetCovSupplyOperationConstructionReadsNoAccount(t *testing.T) {
	f := qualSupplyOperationFixture(t, core.BuiltInFunctionESDTLocalMint)
	for _, name := range []string{core.BuiltInFunctionESDTLocalMint, core.BuiltInFunctionESDTLocalBurn, core.BuiltInFunctionESDTNFTCreate,
		core.BuiltInFunctionESDTNFTAddQuantity, core.BuiltInFunctionESDTNFTBurn} {
		recorder := &lanetCovReadRecorder{AccountsAdapter: f.args.Accounts}
		args := f.args
		args.Accounts = recorder
		op, err := newSupplyNativeOperation(args, name)
		require.NoError(t, err, name)
		require.NotNil(t, op, name)
		require.Zero(t, recorder.reads, "%s: construction reads no account, so the guard holds no error", name)
		require.Nil(t, op.guard.first, name)
	}
	_, err := newSupplyNativeOperation(f.args, core.BuiltInFunctionESDTTransfer)
	require.ErrorIs(t, err, errRouteNativeGuard, "a name outside the five is refused by the switch")
}
