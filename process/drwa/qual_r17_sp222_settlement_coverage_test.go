package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Use the funded native writer to create each delta, and only inject local
// account-store outages. The original import and settlement checks stay in use.
func r17RegistryCoverageWorld(t *testing.T) (*registrySettlementWorld, data.HeaderHandler, *vmcommon.ContractCallInput) {
	t.Helper()
	const token = "TOKEN-abcdef"
	price := sp238ERegistryDeltaPriced
	meta := sp238ERegistryWith(t, price)
	require.NoError(t, meta.registration.RegisterToken(sp279Creator(token, sp279Total(price, 3))))
	_, outputs, err := meta.boundary.Commit()
	require.NoError(t, err)
	w := newRegistrySettlementWorld(t, true)
	b, in := w.delivery(token, sp279Deltas(t, outputs[0])[0], false)
	return w, b, in
}

func TestQualR17SP222RegistryDeliveryStoreOutages(t *testing.T) {
	w, b, in := r17RegistryCoverageWorld(t)
	root := w.root()
	w.beginRegistry(b)
	w.faults.totals = make(map[string]int)
	out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.NoError(t, err)
	require.Empty(t, out.ReturnData)
	totals := w.faults.totals
	w.faults.totals = nil
	w.revert()
	for _, kind := range []string{"load", "read", "write", "save"} {
		require.Positive(t, totals[kind], kind)
		for at := 1; at <= totals[kind]; at++ {
			w.beginRegistry(b)
			w.faults.kind, w.faults.at, w.faults.count = kind, at, 0
			out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
			w.faults.kind = ""
			require.Error(t, err, "%s %d", kind, at)
			require.Nil(t, out)
			w.revert()
			require.Equal(t, root, w.root())
			w.status("TOKEN-abcdef", false, false)
		}
	}
	w.beginRegistry(b)
	out, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.NoError(t, err)
	require.Empty(t, out.ReturnData)
	w.status("TOKEN-abcdef", true, false)
	w.commitRegistry(b)
}

func TestQualR17SP222RegistryDeliveryMissingNativeEvidence(t *testing.T) {
	w, b, in := r17RegistryCoverageWorld(t)
	w.beginRegistry(b)
	root := w.root()
	journal := w.store.JournalLen()
	// Native data can be temporarily unavailable; a missing SCR is not a
	// recorded member and must be retried using the original delivery.
	// Refuse unavailable metachain evidence while the original native
	// block and its unmodified delivery remain selected.
	ref := string(b.(*block.HeaderV3).MetaBlockHashes[0])
	proof := w.src.proofs[ref]
	delete(w.src.proofs, ref)
	unavailable, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.Error(t, err)
	require.Nil(t, unavailable)
	require.Equal(t, journal, w.store.JournalLen())
	w.src.proofs[ref] = proof
	w.oracle.failure = errSP222Fault
	unavailable, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.Error(t, err)
	require.Nil(t, unavailable)
	require.Equal(t, journal, w.store.JournalLen())
	w.oracle.failure = nil
	w.imp.args.Activation = func(uint32, uint64) error { return errSP222Fault }
	unavailable, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.ErrorIs(t, err, errSP222Fault)
	require.Nil(t, unavailable)
	require.Equal(t, journal, w.store.JournalLen())
	w.imp.args.Activation = nil
	savedBudget := w.imp.args.RecipientEvidenceBytes
	w.imp.args.RecipientEvidenceBytes = 1
	unavailable, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.Error(t, err)
	require.Nil(t, unavailable)
	require.Equal(t, journal, w.store.JournalLen())
	w.imp.args.RecipientEvidenceBytes = savedBudget
	miniHash := b.(*block.HeaderV3).MiniBlockHeaders[0].Hash
	mini, ok := w.pool.MiniBlocks().Peek(miniHash)
	require.True(t, ok)
	w.pool.MiniBlocks().Remove(miniHash)
	unavailable, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.Error(t, err)
	require.Nil(t, unavailable)
	require.Equal(t, journal, w.store.JournalLen())
	w.pool.MiniBlocks().Put(miniHash, mini, mini.(*block.MiniBlock).Size())
	w.pool.UnsignedTransactions().RemoveDataFromAllShards(in.CurrentTxHash)
	out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.Error(t, err)
	require.Nil(t, out)
	require.Equal(t, journal, w.store.JournalLen())
	require.Equal(t, root, w.root())
	w.status("TOKEN-abcdef", false, false)
	w.revert()
}

func TestQualR17SP222RegistryConstructionRefusesMissingSupplier(t *testing.T) {
	w, _, _ := r17RegistryCoverageWorld(t)
	require.False(t, w.registry.settlement.IsInterfaceNil())
	require.True(t, (*registrySettlement)(nil).IsInterfaceNil())
	require.ErrorIs(t, w.imp.BindRegistrySettlement(w.registry, 8), ErrInvalidRegistryDelta)
	r, err := NewShardRegistry(w.faults, 0)
	require.NoError(t, err)
	old := w.imp.args.RecipientPools
	w.imp.args.RecipientPools = nil
	require.ErrorIs(t, w.imp.BindRegistrySettlement(r, 8), ErrInvalidRegistryDelta)
	require.Nil(t, r.settlement)
	w.imp.args.RecipientPools = old
	require.ErrorIs(t, w.imp.BindRegistrySettlement(r, 8), ErrInvalidRegistryDelta)
	require.Nil(t, r.settlement)
	require.Nil(t, w.imp.NativeWindowRetention(), "this source does not own native retention")
	require.ErrorIs(t, w.registry.settlement.Admit(registryFinalKey([]byte("TOKEN-abcdef")), 0, nil, nil), ErrInvalidRegistryDelta)
	h := w.next(false)
	w.faults.kind, w.faults.at, w.faults.count = "root", 1, 0
	err = w.begin(h)
	w.faults.kind = ""
	require.ErrorIs(t, err, errSP222Fault)
	require.Zero(t, w.store.JournalLen())
}
