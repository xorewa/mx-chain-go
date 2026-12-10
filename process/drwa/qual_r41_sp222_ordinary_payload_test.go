package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Detached synthetic wire-object and storage-reader contract only. It
// exercises a test double, not native writer output, upstream equivalence,
// canonical membership or application.
func TestQualR41SP222OrdinaryPayloadBytes(t *testing.T) {
	mar, hash := &marshal.GogoProtoMarshalizer{}, sha256.NewSha256()
	reader := &ResultAccountReader{}
	reader.args.Hasher = hash
	reader.args.Marshaller = mar
	encode := func(v interface{}) []byte {
		t.Helper()
		raw, err := mar.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	tx := &transaction.Transaction{Nonce: 4, Value: big.NewInt(3), Data: []byte("ordinary"), GasLimit: 50000}
	txRaw := encode(tx)
	txKey := hash.Compute(string(txRaw))
	scr := &smartContractResult.SmartContractResult{Nonce: 4, Value: big.NewInt(3), Data: []byte("ordinary result"), OriginalTxHash: txKey, PrevTxHash: txKey}
	scrRaw := encode(scr)
	scrKey := hash.Compute(string(scrRaw))
	for _, tc := range []struct {
		name     string
		kind     block.Type
		key, raw []byte
	}{
		{"original", block.TxBlock, txKey, txRaw},
		{"result", block.SmartContractResultBlock, scrKey, scrRaw},
	} {
		t.Run(tc.name, func(t *testing.T) {
			miniRaw := encode(&block.MiniBlock{Type: tc.kind, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{tc.key}})
			miniKey := hash.Compute(string(miniRaw))
			storage := &qualSCRPayloadStorage{
				mini: &qualSCRPayloadStorer{get: func(key []byte, epoch uint32) ([]byte, error) {
					require.Equal(t, miniKey, key)
					require.Equal(t, uint32(12), epoch)
					return miniRaw, nil
				}},
			}
			payload := &qualSCRPayloadStorer{get: func(key []byte, epoch uint32) ([]byte, error) {
				require.Equal(t, tc.key, key)
				require.Equal(t, uint32(12), epoch)
				return tc.raw, nil
			}}
			limit := len(miniKey) + len(tc.key) + len(miniRaw) + len(tc.raw)
			var a, b []byte
			var err error
			if tc.kind == block.TxBlock {
				storage.transactions = payload
				a, b, err = reader.ReadNativeTransactionPayloads(storage, 12, miniKey, tc.key, limit)
			} else {
				storage.results = payload
				a, b, err = reader.ReadNativeSCRPayloads(storage, 12, miniKey, tc.key, limit)
			}
			require.NoError(t, err)
			require.Equal(t, miniRaw, a)
			require.Equal(t, tc.raw, b)
			require.Equal(t, miniKey, hash.Compute(string(a)))
			require.Equal(t, tc.key, hash.Compute(string(b)))
		})
	}
}
