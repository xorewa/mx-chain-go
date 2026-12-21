package drwa

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
)

// blockAbortSupplyContentRefusal returns, from the supply's resource read,
// an error the original's own content decides (TEST ONLY injection point in
// the real native supply owner).
type blockAbortSupplyContentRefusal struct {
	nativeInitialSupplyIngress
	err   error
	calls int
}

func (r *blockAbortSupplyContentRefusal) InitialSupplyResources(*HeaderTimeContext,
	*nativeValidation.NativeOriginalSourceAuthorization, [2]int) (nativeInitialSupplyResources, error) {
	r.calls++
	return nativeInitialSupplyResources{}, r.err
}

// BLOCKABORT (Ok, err): a DRWASupplyChange original refused by its own
// content - holder factors, an active emergency head, its certificate or
// authority signatures, or the native built-in's own gas, funds, frozen,
// paused, role or argument errors - ran through the real signed-original
// processor and returned (Ok, raw error): the preprocess dropped it from the
// block with no fee or nonce and kept it in the pool. It is now an ordinary
// failed transaction: UserError, ErrFailedTransaction, nonce and fee consumed,
// no supply effect (the shared harness's default assertions).
func TestQualBlockAbortSupplyContentRefusalIsAnOrdinaryFailedTransaction(t *testing.T) {
	for _, refusal := range []error{errForwardEligibilityFactor, errForwardComplianceFactor, ErrEmergencyHead,
		errCertificate, errInvalidAuthoritySignatures, nativeBuiltins.ErrNotEnoughGas, nativeBuiltins.ErrInsufficientFunds,
		nativeBuiltins.ErrESDTIsFrozenForAccount, nativeBuiltins.ErrESDTTokenIsPaused, nativeBuiltins.ErrActionNotAllowed,
		nativeBuiltins.ErrInvalidArguments, nativeBuiltins.ErrNegativeValue} {
		refusal := refusal
		t.Run(refusal.Error(), func(t *testing.T) {
			dep2SelectedSetupSupplyRefusal(t, dep2SetupPartialNativeMode{contentRefusal: fmt.Errorf("TEST ONLY content: %w", refusal)})
		})
	}
}

// The refusal classes are exactly the content ones: a trie node missing from
// storage, a containment fault and node-local dependency faults are never
// public refusals.
func TestQualBlockAbortRefusalClassesExcludeNodeFaults(t *testing.T) {
	for _, refusal := range []error{errForwardEligibilityFactor, ErrEmergencyHead, nativeBuiltins.ErrNotEnoughGas,
		errSupplyAccounting, ErrHolderDecisionAdmission} {
		require.True(t, nativeDirectHolderRefusal(fmt.Errorf("TEST ONLY: %w", refusal)), refusal.Error())
	}
	missing := fmt.Errorf("%w: %w", core.NewGetNodeFromDBErrWithKey([]byte("key"), errors.New("TEST ONLY missing node"), "trie"), nativeBuiltins.ErrNotEnoughGas)
	require.True(t, core.IsGetNodeFromDBError(missing))
	require.False(t, nativeDirectHolderRefusal(missing))
	for _, fault := range []error{errRouteNativeGuard, ErrUnavailableHeaderTime, errors.New("TEST ONLY unknown")} {
		require.False(t, nativeDirectHolderRefusal(fault), fault.Error())
	}
}
