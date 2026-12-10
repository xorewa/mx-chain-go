package drwa

import (
	"errors"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/stretchr/testify/require"
)

var errDep2SetupRollbackUnavailable = errors.New("test-only supply rollback service unavailable")

// This TEST ONLY unavailable resource supplier refuses before plan decoding.
// It observes the real native source authorization, but supplies no selected
// budget, authority, profile, or value-effect result.
type dep2SetupRollbackResourceDenied struct {
	nativeInitialSupplyIngress
	t        *testing.T
	original *nativeTx.Transaction
	shard    uint32
	calls    int
}

func (r *dep2SetupRollbackResourceDenied) InitialSupplyResources(h *HeaderTimeContext,
	auth *nativeValidation.NativeOriginalSourceAuthorization, _ [2]int) (nativeInitialSupplyResources, error) {
	r.calls++
	require.NotNil(r.t, h)
	require.True(r.t, auth.MatchesOriginal(r.original, r.shard))
	return nativeInitialSupplyResources{}, errSupplyAccounting
}

// Failed private rollback must preserve both the original refusal and the
// storage error as a fatal native result. The shared real-writer fixture
// confirms no value or fee publication and restores the outer journal.
func TestDep2SetupRollbackUnavailableIsFatal(t *testing.T) {
	dep2SelectedSetupSupplyRefusal(t, dep2SetupPartialNativeMode{rollbackFailed: true})
}
