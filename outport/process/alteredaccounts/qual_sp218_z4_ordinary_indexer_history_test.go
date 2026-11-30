package alteredaccounts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	outportcore "github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	idxdata "github.com/multiversx/mx-chain-es-indexer-go/data"
	"github.com/multiversx/mx-chain-es-indexer-go/process/dataindexer"
	"github.com/multiversx/mx-chain-es-indexer-go/process/elasticproc/accounts"
	"github.com/multiversx/mx-chain-es-indexer-go/process/elasticproc/converters"
	"github.com/multiversx/mx-chain-es-indexer-go/process/elasticproc/tags"
	"github.com/multiversx/mx-chain-es-indexer-go/templates/indices"
	"github.com/multiversx/mx-chain-go/outport/process/alteredaccounts"
	"github.com/multiversx/mx-chain-go/outport/process/alteredaccounts/shared"
	"github.com/multiversx/mx-chain-go/testscommon"
	nodestate "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

const (
	indexerHistoryTimestampMs  uint64 = 1700000123456
	indexerHistoryTimestampSec uint64 = 1700000123
)

// This exercises the ordinary producer's typed outport field and the existing
// indexer dependency's local history serialization. The pool, address, state,
// and timestamp are fixture inputs, not a block, execution, or persisted record.
func TestQualSP218Z4OrdinaryOutportIndexerHistory(t *testing.T) {
	t.Parallel()

	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	addrBytes := bytes.Repeat([]byte{0x4c}, 32)
	addr, err := converter.Encode(addrBytes)
	require.NoError(t, err)
	balanceConverter, err := converters.NewBalanceConverter(18)
	require.NoError(t, err)
	idx, err := accounts.NewAccountsProcessor(converter, balanceConverter)
	require.NoError(t, err)

	cases := []struct {
		name, token, baseBalance, tokenBalance, event, identifier, nonceHex string
		nonce                                                               uint64
		tokenType                                                           uint32
	}{
		{"fungible", "ASSET-12ab34", "2345678901234567890123", "9876543210987654321", core.BuiltInFunctionESDTTransfer, "", "00", 0, uint32(core.Fungible)},
		{"collectible", "COLLECT-34cd56", "9876543210123456789", "42", core.BuiltInFunctionESDTNFTTransfer, "COLLECT-34cd56-0b", "0b", 11, uint32(core.SemiFungible)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reads, tokenReads := 0, 0
			amount := func(s string) *big.Int {
				v, ok := new(big.Int).SetString(s, 10)
				require.True(t, ok)
				return v
			}
			user := &nodestate.UserAccountStub{Address: addrBytes, Balance: amount(c.baseBalance), Nonce: 37, DeveloperRewards: big.NewInt(0), UserName: []byte("fixture")}
			stateToken := &esdt.ESDigitalToken{Type: c.tokenType, Value: amount(c.tokenBalance), Properties: []byte{0, 0}}
			if c.nonce != 0 {
				stateToken.TokenMetaData = &esdt.MetaData{Nonce: c.nonce, Name: []byte("ordinary collectible"), Creator: addrBytes}
			}
			producer, err := alteredaccounts.NewAlteredAccountsProvider(alteredaccounts.ArgsAlteredAccountsProvider{
				ShardCoordinator: &testscommon.ShardsCoordinatorMock{
					ComputeIdCalled: func(a []byte) uint32 { require.Equal(t, addrBytes, a); return 0 },
					SelfIDCalled:    func() uint32 { return 0 },
				},
				AddressConverter: converter,
				AccountsDB: &nodestate.AccountsStub{LoadAccountCalled: func(a []byte) (vmcommon.AccountHandler, error) {
					require.Equal(t, addrBytes, a)
					reads++
					return user, nil
				}},
				EsdtDataStorageHandler: &testscommon.EsdtStorageHandlerStub{GetESDTNFTTokenOnDestinationCalled: func(a vmcommon.UserAccountHandler, _ []byte, nonce uint64) (*esdt.ESDigitalToken, bool, error) {
					require.Same(t, user, a)
					require.Equal(t, c.nonce, nonce)
					tokenReads++
					return stateToken, false, nil
				}},
			})
			require.NoError(t, err)

			pool := &outportcore.TransactionPool{
				Transactions: map[string]*outportcore.TxInfo{"fixture": {Transaction: &transaction.Transaction{SndAddr: addrBytes, RcvAddr: addrBytes, Value: big.NewInt(1)}}},
				Logs:         []*transaction.LogData{{Log: &transaction.Log{Events: []*transaction.Event{{Address: addrBytes, Identifier: []byte(c.event), Topics: [][]byte{[]byte(c.token), new(big.Int).SetUint64(c.nonce).Bytes(), big.NewInt(1).Bytes(), addrBytes}}}}}},
			}
			result, err := producer.ExtractAlteredAccountsFromPool(pool, shared.AlteredAccountsOptions{WithAdditionalOutportData: true})
			require.NoError(t, err)
			require.Equal(t, 1, reads)
			require.Equal(t, 1, tokenReads)
			require.Len(t, result, 1)
			a := result[addr]
			require.NotNil(t, a)
			require.Equal(t, c.baseBalance, a.Balance)
			require.Equal(t, uint64(37), a.Nonce)
			require.Len(t, a.Tokens, 1)
			require.Equal(t, c.token, a.Tokens[0].Identifier)
			require.Equal(t, c.nonce, a.Tokens[0].Nonce)
			require.Equal(t, c.tokenBalance, a.Tokens[0].Balance)
			require.Equal(t, "0000", a.Tokens[0].Properties)

			frame := &outportcore.OutportBlock{AlteredAccounts: result}
			wire, err := frame.Marshal()
			require.NoError(t, err)
			var incoming outportcore.OutportBlock
			require.NoError(t, incoming.Unmarshal(wire))
			require.Equal(t, result, incoming.AlteredAccounts)

			regular, tokens := idx.GetAccounts(incoming.AlteredAccounts)
			require.Len(t, regular, 1)
			require.Len(t, tokens, 1)
			regularMap := idx.PrepareRegularAccountsMap(regular, 0, indexerHistoryTimestampMs)
			require.Len(t, regularMap, 1)
			require.NotNil(t, regularMap[addr])
			require.Equal(t, c.baseBalance, regularMap[addr].Balance)
			require.Equal(t, uint64(37), regularMap[addr].Nonce)
			tokenMap, _ := idx.PrepareAccountsMapESDT(tokens, tags.NewTagsCount(), 0, indexerHistoryTimestampMs)
			require.Len(t, tokenMap, 1)
			for _, entry := range tokenMap {
				require.Equal(t, c.token, entry.TokenName)
				require.Equal(t, c.identifier, entry.TokenIdentifier)
				require.Equal(t, c.nonce, entry.TokenNonce)
				require.Equal(t, c.tokenBalance, entry.Balance)
				require.Equal(t, "0000", entry.Properties)
				if c.nonce != 0 {
					require.NotNil(t, entry.Data)
					require.Equal(t, "ordinary collectible", entry.Data.Name)
					require.Equal(t, addr, entry.Data.Creator)
				}
			}
			regularHistory := idx.PrepareAccountsHistory(regularMap, 0, indexerHistoryTimestampMs)
			tokenHistory := idx.PrepareAccountsHistory(tokenMap, 0, indexerHistoryTimestampMs)
			assertOrdinaryIndexerHistory(t, dataindexer.AccountsHistoryIndex, fmt.Sprintf("%s-%d", addr, indexerHistoryTimestampSec), addr, c.baseBalance, "", "", 0,
				func(buf *idxdata.BufferSlice) error {
					return idx.SerializeAccountsHistory(regularHistory, buf, dataindexer.AccountsHistoryIndex)
				})
			assertOrdinaryIndexerHistory(t, dataindexer.AccountsESDTHistoryIndex, fmt.Sprintf("%s-%s-%s-%d", addr, c.token, c.nonceHex, indexerHistoryTimestampSec), addr, c.tokenBalance, c.token, c.identifier, c.nonce,
				func(buf *idxdata.BufferSlice) error {
					return idx.SerializeAccountsHistory(tokenHistory, buf, dataindexer.AccountsESDTHistoryIndex)
				})
		})
	}
}

// Compare the actual local bulk record with independently supplied field
// expectations, not a second invocation of the serializer.
func assertOrdinaryIndexerHistory(t *testing.T, index, id, address, balance, token, identifier string, nonce uint64, serialize func(*idxdata.BufferSlice) error) {
	t.Helper()
	buf := idxdata.NewBufferSlice(0)
	require.NoError(t, serialize(buf))
	require.Len(t, buf.Buffers(), 1)
	lines := bytes.Split(bytes.TrimSuffix(buf.Buffers()[0].Bytes(), []byte("\n")), []byte("\n"))
	require.Len(t, lines, 2)
	meta := map[string]interface{}{"index": map[string]string{"_index": index, "_id": id}}
	doc := map[string]interface{}{"address": address, "timestamp": indexerHistoryTimestampSec, "timestampMs": indexerHistoryTimestampMs, "balance": balance, "isSender": true, "shardID": 0}
	if token != "" {
		doc["token"] = token
	}
	if identifier != "" {
		doc["identifier"] = identifier
	}
	if nonce != 0 {
		doc["tokenNonce"] = nonce
	}
	m, err := json.Marshal(meta)
	require.NoError(t, err)
	d, err := json.Marshal(doc)
	require.NoError(t, err)
	require.JSONEq(t, string(m), string(lines[0]))
	require.JSONEq(t, string(d), string(lines[1]))
}

// The actual retained ordinary history mappings keep the exact balance text.
func TestQualSP218Z4OrdinaryIndexerHistoryTemplates(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		wire  []byte
		token bool
	}{
		{"native", indices.AccountsHistory.ToBuffer().Bytes(), false},
		{"token", indices.AccountsESDTHistory.ToBuffer().Bytes(), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var obj struct {
				Template struct {
					Mappings struct{ Properties map[string]map[string]string }
				}
			}
			require.NoError(t, json.Unmarshal(c.wire, &obj))
			fields := obj.Template.Mappings.Properties
			require.Equal(t, "keyword", fields["balance"]["type"])
			require.Equal(t, "date", fields["timestamp"]["type"])
			require.Equal(t, "epoch_second", fields["timestamp"]["format"])
			require.Equal(t, "keyword", fields["address"]["type"])
			require.Equal(t, "long", fields["shardID"]["type"])
			if c.token {
				require.Equal(t, "keyword", fields["token"]["type"])
				require.Equal(t, "text", fields["identifier"]["type"])
			}
		})
	}
}
