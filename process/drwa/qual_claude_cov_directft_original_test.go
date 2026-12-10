package drwa

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// claudeDirectFTLocal shapes the signed original as a same-shard FT
// transfer to a labelled synthetic holder address of the source shard.
func claudeDirectFTLocal(t *testing.T) claudeDirectFTShape {
	return func(_ *claudeHolderWorld, _ *HeaderTimeContext, sender, token []byte, quantity *big.Int) ([]byte, []byte, string) {
		destination := sp241SHolder(t, 0)
		require.NotEqual(t, sender, destination)
		return destination, destination, core.BuiltInFunctionESDTTransfer + "@" + hex.EncodeToString(token) + "@" + hex.EncodeToString(quantity.Bytes())
	}
}

// originalOwner installs the native transfer parser and a labelled
// synthetic direct-holder gas next to the source world's owners.
func (w *claudeDirectFTSourceWorld) originalOwner(t *testing.T, current *claudeDirectFTCurrent) *NativeDirectHolderOwner {
	t.Helper()
	owner := w.executeOwner(current, &claudeDirectFTSourceOwner{})
	parser, err := parsers.NewESDTTransferParser(w.codec.marshaller)
	require.NoError(t, err)
	owner.args.TransferParser = parser
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(owner.args.Builtins)
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	owner.args.NativeContainer = creator.BuiltInFunctionContainer()
	owner.args.Classifier = NewShardClassification(claudeDirectFTRegistry{regulated: bytes.Clone(w.token)})
	owner.args.EnforcedAt = func(uint32, uint64) bool { return true } // labelled synthetic enforcement answer
	owner.args.DirectHolderGas = 10                                   // labelled synthetic gate gas, not a programme profile
	return owner
}

// originalInput is the native processor's input for the signed original,
// bound to its genuine authentication hash.
func (w *claudeDirectFTSourceWorld) originalInput(t *testing.T, owner *NativeDirectHolderOwner) *vmcommon.ContractCallInput {
	t.Helper()
	selected, err := owner.selectedOriginal(w.tx)
	require.NoError(t, err)
	hash := w.lease.Hash()
	return &vmcommon.ContractCallInput{Function: selected.function, RecipientAddr: bytes.Clone(w.tx.RcvAddr),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(w.tx.SndAddr), Arguments: cloneFields(selected.arguments), CallValue: big.NewInt(0),
			GasPrice: w.tx.GasPrice, GasProvided: w.tx.GasLimit, CurrentTxHash: hash, OriginalTxHash: hash, PrevTxHash: hash,
			AsyncArguments: &vmcommon.AsyncArguments{}}}
}

// currentBinding is the actual current CEB binding of the token on the
// shard, read through the native lifecycle reader.
func (w *claudeDirectFTSourceWorld) currentBinding(t *testing.T) positionTransferBinding {
	t.Helper()
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{w.store}, nativeOwned: true}
	current, err := w.setup.currentLifecycleInBoundary(boundary)
	require.NoError(t, err)
	epoch, hash, err := currentNativeValueBinding(current, w.token)
	require.NoError(t, err)
	return positionTransferBinding{token: bytes.Clone(w.token), epoch: epoch, cebHash: hash}
}

// The genuine authenticated same-shard FT original reaches the actual F07
// policy adapter, the synthetic position owner with the actual current CEB
// binding, the actual native ESDTTransfer operation and direct-holder route,
// and the original's own amount check in the native journal. The installed
// F07 policy of this world has an unset direct route profile and no route
// policy owner, so the route's gate gas is denied there (HOLD: "Unset
// profile fields deny direct routes") before any native transfer. Each
// single change refuses at its own check with the exact cause and no change.
func TestQualClaudeCovDirectFTExecuteOriginalLocal(t *testing.T) {
	w := newClaudeDirectFTSourceWorldShaped(t, claudeDirectFTLocal(t))
	binding := w.currentBinding(t)
	for _, tc := range []struct {
		name     string
		change   func(*NativeDirectHolderOwner, *claudeDirectFTCurrent)
		want     error
		bindings int
	}{
		{name: "unset direct route profile denies the route", want: errDirectHolderRoute, bindings: 1},
		{name: "not enforced at the evaluated header", want: errDirectHolderRoute,
			change: func(o *NativeDirectHolderOwner, _ *claudeDirectFTCurrent) {
				o.args.EnforcedAt = func(uint32, uint64) bool { return false }
			}},
		{name: "position binding of another token", want: errDirectHolderRoute, bindings: 1,
			change: func(_ *NativeDirectHolderOwner, c *claudeDirectFTCurrent) { c.binding.token = []byte("OTHER-abcdef") }},
		{name: "no direct-holder gas", want: errDirectHolderRoute,
			change: func(o *NativeDirectHolderOwner, _ *claudeDirectFTCurrent) { o.args.DirectHolderGas = 0 }},
		{name: "position owner refuses", want: errClaudeDirectFT, bindings: 1,
			change: func(_ *NativeDirectHolderOwner, c *claudeDirectFTCurrent) { c.err = errClaudeDirectFT }},
		{name: "native transfer factory unavailable", want: nativeBuiltins.ErrNilMarshalizer, bindings: 1,
			change: func(o *NativeDirectHolderOwner, _ *claudeDirectFTCurrent) { o.args.Builtins.Marshalizer = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := &claudeDirectFTCurrent{binding: cloneDirectBinding(binding)}
			owner := w.originalOwner(t, current)
			input := w.originalInput(t, owner)
			if tc.change != nil {
				tc.change(owner, current)
			}
			root, journal := qualSP224State(t, w.store)
			out, err := owner.ExecuteOriginal(w.tx, w.lease, input)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, out)
			after, at := qualSP224State(t, w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, at)
			require.Equal(t, tc.bindings, current.bindings)
		})
	}
}

// A genuine authenticated single NFT-transfer self-call of the regulated
// token is selected, but it is neither the ordered batch nor the standalone
// FT form: it refuses before any position owner, policy or native operation.
func TestQualClaudeCovDirectFTExecuteOriginalOtherForm(t *testing.T) {
	var destination []byte
	w := newClaudeDirectFTSourceWorldShaped(t, func(_ *claudeHolderWorld, _ *HeaderTimeContext, sender, token []byte, quantity *big.Int) ([]byte, []byte, string) {
		destination = sp241SHolder(t, 0)
		return destination, sender, core.BuiltInFunctionESDTNFTTransfer + "@" + hex.EncodeToString(token) + "@00@" +
			hex.EncodeToString(quantity.Bytes()) + "@" + hex.EncodeToString(destination)
	})
	current := &claudeDirectFTCurrent{binding: w.currentBinding(t)}
	owner := w.originalOwner(t, current)
	selected, err := owner.selectedOriginal(w.tx)
	require.NoError(t, err)
	require.Equal(t, core.BuiltInFunctionESDTNFTTransfer, selected.function)
	require.Equal(t, destination, selected.destination)
	input := w.originalInput(t, owner)
	root, journal := qualSP224State(t, w.store)
	out, err := owner.ExecuteOriginal(w.tx, w.lease, input)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Nil(t, out)
	after, at := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	require.Zero(t, current.bindings)
}
