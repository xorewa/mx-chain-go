package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A rejected route must not enter the native writer or consume its operation.
// Only ordinary token balances and a detached synthetic local reader are used.
func TestQualR24SP281CRoutePreflightPreservesOrdinaryState(t *testing.T) {
	for _, name := range []string{"missing_source_callback", "missing_reader", "unrelated_store"} {
		t.Run(name, func(t *testing.T) {
			fixture := routeOperationFixture(t)
			operation := fixture.operation(t)
			before, err := fixture.store.RootHash()
			require.NoError(t, err)
			var reader *setupLocalStateReader
			var sourceOnly bool
			if name == "missing_source_callback" {
				sourceOnly = true
			}
			if name == "unrelated_store" {
				_, reader, _ = qualLocalSetupNew(t, uint32(core.Fungible), true, true)
			}
			gate := &routeOperationTestGate{check: func(string, []byte, *vmcommon.ParsedESDTTransfers, *vmcommon.ContractCallInput) error {
				t.Fatal("rejected preflight entered the transfer gate")
				return nil
			}}
			resolve := func(vmcommon.AccountsAdapter, *vmcommon.ContractCallInput) (vmcommon.UserAccountHandler, vmcommon.UserAccountHandler, error) {
				t.Fatal("rejected preflight attempted to resolve accounts")
				return nil, nil, nil
			}
			out, parsed, err := operation.executeOwnedPositionRoute(nil, reader, nil, fixture.input, gate, resolve,
				positionTransferBinding{}, sourceOnly, false, nil)
			require.ErrorIs(t, err, errSetupLocalState)
			require.Nil(t, out)
			require.Nil(t, parsed)
			require.False(t, operation.used)
			require.False(t, operation.running)
			after, err := fixture.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, big.NewInt(100), fixture.balance(t, fixture.source))
			require.Equal(t, big.NewInt(20), fixture.balance(t, fixture.destination))
			require.Equal(t, big.NewInt(100), fixture.balance(t, fixture.other))
		})
	}
}
