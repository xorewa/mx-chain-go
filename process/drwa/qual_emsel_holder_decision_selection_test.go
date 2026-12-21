package drwa

import (
	"bytes"
	"math/big"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// EMSEL E4 (entry 316), taken alone from 49d4fc3d71d: the holder-decision
// original hook selected a transaction by a caller-controlled name and then
// refused it with an error that aborts block creation. Only the decision
// original's own shape is selected now; the E1/E2 emergency parts of that
// commit are not part of this change.

func TestQualEmselHolderDecisionNameSelectsOnlyTheOriginalShape(t *testing.T) {
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, InstallNativeHolderDecisionOriginals(container, w.setup, w.a))
	o := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: w.setup, Holder: w.a, NativeContainer: container}}
	for _, name := range []string{NativeHolderEligibilityFunction, NativeHolderFinancialCrimeFunction} {
		original := &nativeTx.Transaction{SndAddr: w.holder, RcvAddr: w.holder, Value: new(big.Int), Data: []byte(name + "@01@02")}
		require.True(t, o.SelectHolderDecisionOriginal(original), "the decision original shape stays with DRWA")
		for label, change := range map[string]func(*nativeTx.Transaction){
			"value":              func(tx *nativeTx.Transaction) { tx.Value = big.NewInt(1) },
			"nil value":          func(tx *nativeTx.Transaction) { tx.Value = nil },
			"guardian":           func(tx *nativeTx.Transaction) { tx.GuardianAddr = bytes.Clone(w.holder) },
			"guardian signature": func(tx *nativeTx.Transaction) { tx.GuardianSignature = []byte{1} },
			"relayer":            func(tx *nativeTx.Transaction) { tx.RelayerAddr = bytes.Clone(w.holder) },
			"relayer signature":  func(tx *nativeTx.Transaction) { tx.RelayerSignature = []byte{1} },
			"remote sender":      func(tx *nativeTx.Transaction) { tx.SndAddr = sp241SHolder(t, (w.n.shard+1)%3) },
			"remote receiver":    func(tx *nativeTx.Transaction) { tx.RcvAddr = sp241SHolder(t, (w.n.shard+1)%3) },
		} {
			ordinary := *original
			change(&ordinary)
			require.False(t, o.SelectHolderDecisionOriginal(&ordinary), "%s %s keeps the upstream built-in path", name, label)
		}
	}
	require.False(t, o.SelectHolderDecisionOriginal(&nativeTx.Transaction{SndAddr: w.holder, RcvAddr: w.holder,
		Value: new(big.Int), Data: []byte("ordinaryFunction@01")}))
	var none *NativeDirectHolderOwner
	require.False(t, none.SelectHolderDecisionOriginal(&nativeTx.Transaction{Value: new(big.Int)}))
	require.False(t, (&NativeDirectHolderOwner{}).SelectHolderDecisionOriginal(&nativeTx.Transaction{Value: new(big.Int)}))
}
