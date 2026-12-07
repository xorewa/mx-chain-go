package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Construction must have the concrete native account store before an
// operation can even be supplied. This checks internal wiring only: no
// transaction, input, authority, or native execution is requested.
func TestQualR17SupplyConstructionRequiresNativeStore(t *testing.T) {
	wrong := &qualCICovFailingAccounts{}
	var absent *state.AccountsDB
	for _, tc := range []struct {
		name  string
		store vmcommon.AccountsAdapter
	}{
		{"incompatible adapter", wrong},
		{"absent concrete store", absent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op := &supplyNativeOperation{store: tc.store}
			reader := &setupLocalStateReader{current: &currentLifecycleReader{}}
			out, err := op.executeOwnedBound(nil, reader, nil, nil, nil, nil, supplyWriteBinding{}, false, nil)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Nil(t, out)
			require.Zero(t, wrong.calls)
			require.False(t, op.used)
			require.False(t, op.running)
		})
	}
}
