package esdtSupply

import (
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	storagemock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// Separate local historical reporting database; no native account, token
// operation, authority, or chain execution is installed or invoked.
func withSP249OrdinaryReportDB(t *testing.T, path string, f func(*suppliesProcessor, storage.Storer)) {
	t.Helper()
	cacher, err := cache.NewLRUCache(16)
	require.NoError(t, err)
	db, err := database.NewSerialDB(path, 1, 10, 4, 0)
	require.NoError(t, err)
	store, err := storageunit.NewStorageUnit(cacher, db)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	reader, err := NewSuppliesProcessor(&marshal.GogoProtoMarshalizer{}, store, &storagemock.StorerStub{}, &storagemock.StorerStub{})
	require.NoError(t, err)
	f(reader, store)
}

func sp249OrdinaryReportEvent(operation, token string, nonce uint64, amount *big.Int) *transaction.Event {
	return &transaction.Event{Identifier: []byte(operation), Topics: [][]byte{
		[]byte(token), new(big.Int).SetUint64(nonce).Bytes(), amount.Bytes(),
	}}
}

func sp249OrdinaryReportLogs(events ...*transaction.Event) []data.LogDataHandler {
	return []data.LogDataHandler{&transaction.LogData{TxHash: "ordinary-report-fixture", Log: &transaction.Log{Events: events}}}
}

func sp249OrdinaryReportKey(token string, nonce uint64) string {
	if nonce == 0 {
		return token
	}
	return token + "-" + hex.EncodeToString(new(big.Int).SetUint64(nonce).Bytes())
}

func sp249OrdinaryRead(t *testing.T, p *suppliesProcessor, key string, live, minted, burned *big.Int) []byte {
	t.Helper()
	got, err := p.GetESDTSupply(key)
	require.NoError(t, err)
	require.NotNil(t, got.GetSupply())
	require.NotNil(t, got.GetMinted())
	require.NotNil(t, got.GetBurned())
	// Numeric equality, not the representation of a zero big.Int's backing slice.
	require.Zero(t, live.Cmp(got.GetSupply()))
	require.Zero(t, minted.Cmp(got.GetMinted()))
	require.Zero(t, burned.Cmp(got.GetBurned()))
	require.Zero(t, live.Cmp(new(big.Int).Sub(minted, burned)))
	raw, err := got.Marshal()
	require.NoError(t, err)
	var decoded SupplyESDT
	require.NoError(t, decoded.Unmarshal(raw))
	require.True(t, got.Equal(&decoded))
	return raw
}

// Family labels describe the synthetic history fixture only. The ordinary
// report index has no family field, so this cannot attest a native family.
func TestQualSP249OrdinaryFamilyReportPersistence(t *testing.T) {
	rows := []struct {
		name, token string
		nonce       uint64
		quantity    int64
	}{
		{"fungible", "FUNG-abcdef", 0, 17},
		{"nft-v2", "NFTV-abcdef", 127, 1},
		{"sft", "SEMI-abcdef", 128, 19},
		{"meta", "META-abcdef", 255, 23},
		{"dynamic-nft", "DNFT-abcdef", 256, 1},
		{"dynamic-sft", "DSFT-abcdef", 65535, 29},
		{"dynamic-meta", "DMET-abcdef", 65536, 31},
	}
	path := t.TempDir()
	earlier := make(map[string][]byte)
	withSP249OrdinaryReportDB(t, path, func(p *suppliesProcessor, _ storage.Storer) {
		var events []*transaction.Event
		for _, row := range rows {
			op := core.BuiltInFunctionESDTNFTCreate
			if row.nonce == 0 {
				op = core.BuiltInFunctionESDTLocalMint
			}
			events = append(events, sp249OrdinaryReportEvent(op, row.token, row.nonce, big.NewInt(row.quantity)))
		}
		require.NoError(t, p.ProcessLogs(1, sp249OrdinaryReportLogs(events...)))
		for _, row := range rows {
			quantity := big.NewInt(row.quantity)
			key := sp249OrdinaryReportKey(row.token, row.nonce)
			earlier[key] = sp249OrdinaryRead(t, p, key, quantity, quantity, big.NewInt(0))
			if row.nonce != 0 {
				require.Equal(t, earlier[key], sp249OrdinaryRead(t, p, row.token, quantity, quantity, big.NewInt(0)))
			}
		}
	})
	withSP249OrdinaryReportDB(t, path, func(p *suppliesProcessor, store storage.Storer) {
		for _, row := range rows {
			quantity := big.NewInt(row.quantity)
			key := sp249OrdinaryReportKey(row.token, row.nonce)
			raw := sp249OrdinaryRead(t, p, key, quantity, quantity, big.NewInt(0))
			require.Equal(t, earlier[key], raw)
			persisted, err := store.Get([]byte(key))
			require.NoError(t, err)
			require.Equal(t, raw, persisted)
			if row.nonce != 0 {
				require.Equal(t, raw, sp249OrdinaryRead(t, p, row.token, quantity, quantity, big.NewInt(0)))
			}
			t.Logf("ORDINARY_FAMILY_SUPPLY %s %x", row.name, sha256.Sum256(raw))
		}
	})
}
