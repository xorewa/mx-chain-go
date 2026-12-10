package esdtSupply

import (
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

// Already-formed ordinary reporting observations: the zero live amount is
// not a programme terminal decision, claim settlement, or a token operation.
func TestQualSP249OrdinaryTerminalReportReadback(t *testing.T) {
	type family struct {
		token  string
		nonce  uint64
		amount int64
	}
	rows := []family{
		{"FUNG-abcdef", 0, 17}, {"NFTV-abcdef", 127, 1},
		{"SEMI-abcdef", 127, 19}, {"META-abcdef", 127, 23},
		{"DNFT-abcdef", 127, 1}, {"DSFT-abcdef", 127, 29}, {"DMET-abcdef", 127, 31},
	}
	path := t.TempDir()
	zero := big.NewInt(0)
	withSP249OrdinaryReportDB(t, path, func(p *suppliesProcessor, _ storage.Storer) {
		var initial, terminal []*transaction.Event
		for _, row := range rows {
			amount := big.NewInt(row.amount)
			add, remove := core.BuiltInFunctionESDTNFTCreate, core.BuiltInFunctionESDTNFTBurn
			if row.nonce == 0 {
				add, remove = core.BuiltInFunctionESDTLocalMint, core.BuiltInFunctionESDTLocalBurn
			}
			initial = append(initial, sp249OrdinaryReportEvent(add, row.token, row.nonce, amount))
			if row.nonce != 0 {
				initial = append(initial, sp249OrdinaryReportEvent(add, row.token, row.nonce+1, amount))
			}
			terminal = append(terminal, sp249OrdinaryReportEvent(remove, row.token, row.nonce, amount))
		}
		require.NoError(t, p.ProcessLogs(1, sp249OrdinaryReportLogs(initial...)))
		for _, row := range rows {
			amount := big.NewInt(row.amount)
			sp249OrdinaryRead(t, p, sp249OrdinaryReportKey(row.token, row.nonce), amount, amount, zero)
		}
		require.NoError(t, p.ProcessLogs(2, sp249OrdinaryReportLogs(terminal...)))
	})
	withSP249OrdinaryReportDB(t, path, func(p *suppliesProcessor, store storage.Storer) {
		for _, row := range rows {
			amount := big.NewInt(row.amount)
			key := sp249OrdinaryReportKey(row.token, row.nonce)
			raw := sp249OrdinaryRead(t, p, key, zero, amount, amount)
			stored, err := store.Get([]byte(key))
			require.NoError(t, err)
			require.Equal(t, raw, stored)
			// Unobserved records may present zero, but their historical
			// counters are not an observed zero-live report.
			absent := sp249OrdinaryReportKey(row.token, row.nonce+2)
			missing := sp249OrdinaryRead(t, p, absent, zero, zero, zero)
			require.NotEqual(t, missing, raw)
			_, err = store.Get([]byte(absent))
			require.ErrorIs(t, err, storage.ErrKeyNotFound)
			if row.nonce != 0 {
				sp249OrdinaryRead(t, p, sp249OrdinaryReportKey(row.token, row.nonce+1), amount, amount, zero)
				sp249OrdinaryRead(t, p, row.token, amount, new(big.Int).Mul(amount, big.NewInt(2)), amount)
			}
			t.Logf("ORDINARY_TERMINAL_SUPPLY %s %x", row.token, sha256.Sum256(raw))
		}
	})
}
