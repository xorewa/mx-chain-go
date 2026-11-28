package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// closingUnregulatedGate classifies every transfer as not regulated.
type closingUnregulatedGate struct{ checks int }

func (*closingUnregulatedGate) Classify(string, [][]byte) (bool, error) { return false, nil }
func (g *closingUnregulatedGate) CheckTransfer(string, []byte, *vmcommon.ParsedESDTTransfers, *vmcommon.ContractCallInput) error {
	g.checks++
	return nil
}
func (g *closingUnregulatedGate) IsInterfaceNil() bool { return g == nil }

// The native route is the path of a regulated transfer only. A transfer its
// policy classifies as not regulated is refused by the route: it is not moved
// under the route's accounts, and the ordinary path is not taken from here.
func TestQualClosingRouteRefusesATransferThatIsNotRegulated(t *testing.T) {
	f := routeOperationFixture(t)
	owner, err := NewRollbackContainment(f.store)
	require.NoError(t, err)
	gate := &closingUnregulatedGate{}
	err = owner.Execute(func() (*vmcommon.VMOutput, error) {
		out, _, e := f.operation(t).execute(f.input, gate, f.resolve)
		require.Nil(t, out)
		return out, e
	})
	require.Error(t, err)
	require.Zero(t, gate.checks, "no transfer check for a transfer that is not regulated")
	require.Equal(t, big.NewInt(100), f.balance(t, f.source))
	require.Equal(t, big.NewInt(20), f.balance(t, f.destination))
}

// A position-tracked batch may touch only as many position leaves as its
// binding allows: a leaf per holder and nonce. A two-nonce batch between two
// holders needs four; with a binding for fewer it is refused before a balance
// is read, and supply and positions are what they were. With the full
// binding the same batch is admitted.
func TestQualClosingPositionBatchIsBoundedByItsLeafAllowance(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.SemiFungible)
	other := bytes.Repeat([]byte{0x22}, len(w.origin))
	other[len(other)-1] = w.origin[len(w.origin)-1]
	recipient, err := w.db.LoadAccount(other)
	require.NoError(t, err)
	require.NoError(t, w.db.SaveAccount(recipient))
	qualRecordPut(t, &qualNativeStore{AccountsAdapter: w.db}, append([]byte(lifecycleRecordPrefix), qualRecordFrame(w.token)...),
		qualRecordFrame(w.token, []byte{0, 0, 0, 0, 0, 0, 0, 1}, []byte("OPEN")))
	w.begin(t)
	mint := w.input(core.BuiltInFunctionESDTNFTCreate, w.origin, w.origin, w.token, []byte{5}, []byte("name"), nil, nil, nil, []byte("uri"))
	require.NoError(t, w.supply(t, mint, 0, nil))
	w.refresh(t)
	require.NoError(t, w.supply(t, mint, 1, nil))
	w.refresh(t)
	supplyKey, positionKey := qualSetupKeys()
	supplyBefore, positionBefore := w.read(t, supplyKey), w.read(t, positionKey)
	root, err := w.db.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal, outputs := w.db.JournalLen(), len(w.owner.outputs)
	transfer := func(maxLegs, maxKeys int) error {
		input := w.input(core.BuiltInFunctionMultiESDTNFTTransfer, w.origin, w.origin,
			other, []byte{2}, w.token, []byte{2}, []byte{2}, w.token, []byte{1}, []byte{3})
		op, opErr := newRouteNativeOperation(w.args, input.Function, func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
			return &routeOperationTestPayable{}, nil
		})
		require.NoError(t, opErr)
		resolver := &routeOperationTestFixture{args: w.args}
		return w.owner.executeOwned(func(owner *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			output, _, runErr := op.executeOwnedPositions(owner, w.reader, w.setup.context, input, &routeOperationTestGate{}, resolver.resolve,
				positionTransferBinding{token: w.token, cebHash: w.setup.hash, epoch: 1, maxLegs: maxLegs, maxKeys: maxKeys, leafVersion: &w.leafVersion})
			if runErr != nil {
				return nil, runErr
			}
			return []*vmcommon.VMOutput{output}, nil
		})
	}
	for label, binding := range map[string][2]int{
		"one leg allowed for a two-leg batch":        {1, 4},
		"one leaf allowed":                           {2, 1},
		"two leaves allowed: one nonce, two holders": {2, 2},
		"three leaves allowed":                       {2, 3},
	} {
		require.ErrorIs(t, transfer(binding[0], binding[1]), errSetupLocalState, label)
		after, rootErr := w.db.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after, label)
		require.Equal(t, journal, w.db.JournalLen(), label)
		require.Len(t, w.owner.outputs, outputs, label)
		require.Equal(t, positionBefore, w.read(t, positionKey), label)
		require.Equal(t, supplyBefore, w.read(t, supplyKey), label)
	}
	require.NoError(t, transfer(2, 4))
	require.Equal(t, supplyBefore, w.read(t, supplyKey), "a transfer changes no supply")
	require.NotEqual(t, positionBefore, w.read(t, positionKey))
}
