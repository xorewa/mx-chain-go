package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// The native, already-initialized local supply owner accepts only a cap that
// fits its own exact record width. The cap is a labelled test supplier, not a
// competent programme limit. An unavailable/out-of-domain cap must leave the
// original native journal, supply and positions untouched; an ordinary fixture
// cap then allows the same local component operation.
func TestQualR24NextSupplyCapWidth(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	before, err := w.db.RootHash()
	require.NoError(t, err)
	before = bytes.Clone(before)
	journal := w.db.JournalLen()
	supply := bytes.Clone(w.host.supply)
	positions := bytes.Clone(w.host.positions)
	input := w.input(core.BuiltInFunctionESDTLocalMint, w.origin, w.origin, w.token, []byte{3})
	unavailable := new(big.Int).Lsh(big.NewInt(1), uint(8*w.reader.records.maxAmountBytes))
	require.ErrorIs(t, w.supply(t, input, 0, unavailable), errSupplyAccounting)
	after, err := w.db.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, w.db.JournalLen())
	w.refresh(t)
	require.Equal(t, supply, w.host.supply)
	require.Equal(t, positions, w.host.positions)
	require.Empty(t, w.owner.outputs)
	require.NoError(t, w.supply(t, input, 0, big.NewInt(5)))
	w.refresh(t)
	require.Equal(t, big.NewInt(3), w.recordsSupply(t).accounting.liveSupply)
	require.Equal(t, uint64(1), w.recordsSupply(t).accounting.nextSupplyNonce)
	w.positions(t, 1, 3)
	require.NoError(t, w.owner.Abort())
}
