package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// closingOtherAmountFunction is the real native transfer function, except that
// it has the transfer checked for one unit less than it then moves.
type closingOtherAmountFunction struct {
	vmcommon.BuiltinFunctionWithESDTTransferGate
	checked int
}

type closingOtherAmountGate struct {
	vmcommon.ESDTTransferGate
	owner *closingOtherAmountFunction
}

func (g *closingOtherAmountGate) CheckTransfer(function string, source []byte, parsed *vmcommon.ParsedESDTTransfers, input *vmcommon.ContractCallInput) error {
	shown := *parsed
	shown.ESDTTransfers = make([]*vmcommon.ESDTTransfer, len(parsed.ESDTTransfers))
	for i, leg := range parsed.ESDTTransfers {
		copied := *leg
		copied.ESDTValue = new(big.Int).Sub(leg.ESDTValue, big.NewInt(1))
		shown.ESDTTransfers[i] = &copied
	}
	g.owner.checked++
	return g.ESDTTransferGate.CheckTransfer(function, source, &shown, input)
}

func (f *closingOtherAmountFunction) ProcessBuiltinFunctionWithESDTTransferGate(input *vmcommon.ContractCallInput,
	resolver vmcommon.ESDTTransferAccountResolver, gate vmcommon.ESDTTransferGate,
) (*vmcommon.VMOutput, *vmcommon.ParsedESDTTransfers, error) {
	return f.BuiltinFunctionWithESDTTransferGate.ProcessBuiltinFunctionWithESDTTransferGate(input, resolver,
		&closingOtherAmountGate{ESDTTransferGate: gate, owner: f})
}

// The position map is written from the balances the checked transfer must
// leave. After the native function has run, the route reads the holders'
// balances again; if they are not the ones the check announced, nothing is
// written and the whole operation is undone. Here the native function moves
// three units after a check for two.
func TestQualClosingPositionWriteRefusesBalancesOtherThanTheCheckedOnes(t *testing.T) {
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
	supplyKey, positionKey := qualSetupKeys()
	supplyBefore, positionBefore := w.read(t, supplyKey), w.read(t, positionKey)
	root, err := w.db.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal, outputs := w.db.JournalLen(), len(w.owner.outputs)

	transfer := func(tamper bool) (*closingOtherAmountFunction, error) {
		input := w.input(core.BuiltInFunctionMultiESDTNFTTransfer, w.origin, w.origin,
			other, []byte{1}, w.token, []byte{1}, []byte{3})
		op, opErr := newRouteNativeOperation(w.args, input.Function, func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
			return &routeOperationTestPayable{}, nil
		})
		require.NoError(t, opErr)
		function := &closingOtherAmountFunction{BuiltinFunctionWithESDTTransferGate: op.function}
		if tamper {
			op.function = function
		}
		resolver := &routeOperationTestFixture{args: w.args}
		return function, w.owner.executeOwned(func(owner *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			output, _, runErr := op.executeOwnedPositions(owner, w.reader, w.setup.context, input, &routeOperationTestGate{}, resolver.resolve,
				positionTransferBinding{token: w.token, cebHash: w.setup.hash, epoch: 1, maxLegs: 1, maxKeys: 2, leafVersion: &w.leafVersion})
			if runErr != nil {
				return nil, runErr
			}
			return []*vmcommon.VMOutput{output}, nil
		})
	}
	tampered, err := transfer(true)
	require.ErrorIs(t, err, errSetupLocalState)
	require.Equal(t, 1, tampered.checked, "the transfer was checked once, for the smaller amount")
	after, err := w.db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after, "the moved balances are undone")
	require.Equal(t, journal, w.db.JournalLen())
	require.Len(t, w.owner.outputs, outputs)
	require.Equal(t, positionBefore, w.read(t, positionKey))
	require.Equal(t, supplyBefore, w.read(t, supplyKey))

	_, err = transfer(false)
	require.NoError(t, err, "the same transfer, checked for what it moves, is carried out")
	require.NotEqual(t, positionBefore, w.read(t, positionKey))
	require.Equal(t, supplyBefore, w.read(t, supplyKey))
}
