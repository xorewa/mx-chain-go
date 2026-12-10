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

// Wide ordinary collection and nonce report arithmetic across a local
// reporting restart; this is not an authoritative holder or shard aggregate.
func TestQualSP249OrdinaryWideAggregateReadback(t *testing.T) {
	n := func(s string) *big.Int {
		value, ok := new(big.Int).SetString(s, 10)
		require.True(t, ok)
		return value
	}
	zero := big.NewInt(0)
	rows := []struct {
		nonce                         uint64
		initial, live, minted, burned string
	}{
		{1, "1208925819614629174706213", "1208944266358702884257840", "1208944266358702884257840", "0"},
		{256, "2417851639229258349412371", "2417851639229258349412371", "2417851639229258349412371", "0"},
		{65536, "3626777458843887524118629", "3626740565355740105015384", "3626777458843887524118629", "36893488147419103245"},
	}
	collection := []string{"SEMI-abcdef", "META-abcdef", "DSFT-abcdef", "DMET-abcdef"}
	path := t.TempDir()
	withSP249OrdinaryReportDB(t, path, func(p *suppliesProcessor, _ storage.Storer) {
		var events []*transaction.Event
		for _, token := range collection {
			for _, row := range rows {
				events = append(events, sp249OrdinaryReportEvent(core.BuiltInFunctionESDTNFTCreate, token, row.nonce, n(row.initial)))
			}
		}
		require.NoError(t, p.ProcessLogs(1, sp249OrdinaryReportLogs(events...)))
		for _, token := range collection {
			sp249OrdinaryRead(t, p, token, n("7253554917687775048237213"), n("7253554917687775048237213"), zero)
		}
	})
	withSP249OrdinaryReportDB(t, path, func(p *suppliesProcessor, _ storage.Storer) {
		var events []*transaction.Event
		for _, token := range collection {
			events = append(events,
				sp249OrdinaryReportEvent(core.BuiltInFunctionESDTNFTAddQuantity, token, 1, n("18446744073709551627")),
				sp249OrdinaryReportEvent(core.BuiltInFunctionESDTNFTBurn, token, 65536, n("36893488147419103245")))
		}
		require.NoError(t, p.ProcessLogs(2, sp249OrdinaryReportLogs(events...)))
	})
	withSP249OrdinaryReportDB(t, path, func(p *suppliesProcessor, store storage.Storer) {
		for _, token := range collection {
			live, minted, burned := new(big.Int), new(big.Int), new(big.Int)
			for _, row := range rows {
				key := sp249OrdinaryReportKey(token, row.nonce)
				raw := sp249OrdinaryRead(t, p, key, n(row.live), n(row.minted), n(row.burned))
				var observed SupplyESDT
				require.NoError(t, observed.Unmarshal(raw))
				live.Add(live, observed.Supply)
				minted.Add(minted, observed.Minted)
				burned.Add(burned, observed.Burned)
				// Caller-owned report changes cannot change the stored view.
				observed.Supply.SetInt64(1)
				require.Equal(t, raw, sp249OrdinaryRead(t, p, key, n(row.live), n(row.minted), n(row.burned)))
				t.Logf("ORDINARY_AGGREGATE_SUPPLY %s %d %x", token, row.nonce, sha256.Sum256(raw))
			}
			require.Equal(t, "7253536470943701338685595", live.String())
			require.Equal(t, "7253573364431848757788840", minted.String())
			require.Equal(t, "36893488147419103245", burned.String())
			raw := sp249OrdinaryRead(t, p, token, live, minted, burned)
			persisted, err := store.Get([]byte(token))
			require.NoError(t, err)
			require.Equal(t, raw, persisted)
			t.Logf("ORDINARY_AGGREGATE_SUPPLY %s collection %x", token, sha256.Sum256(raw))
		}
	})
}
