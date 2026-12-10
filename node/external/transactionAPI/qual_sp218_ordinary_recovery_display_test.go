package transactionAPI

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/node/mock"
	dbmock "github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/genericMocks"
	"github.com/stretchr/testify/require"
)

// Detached ordinary report readback: independently reconstruct a local reader
// from retained synthetic bytes, then change only its declared shard. This does
// not execute transactions, start a node, or establish canonical finality.
func TestQualSP218OrdinaryRecoveryDisplay(t *testing.T) {
	mar := &marshal.GogoProtoMarshalizer{}
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	sender := bytes.Repeat([]byte{0x31}, 32)
	same := bytes.Repeat([]byte{0x32}, 32)
	cross := bytes.Repeat([]byte{0x33}, 32)
	relayer := bytes.Repeat([]byte{0x34}, 32)

	for _, route := range []struct {
		name        string
		receiver    []byte
		destination uint32
		relayed     bool
	}{{"same-shard", same, 1, false}, {"cross-shard", cross, 2, false}, {"relayed", cross, 2, true}} {
		t.Run(route.name, func(t *testing.T) {
			dir := t.TempDir()
			for i, name := range []string{"retained", "restart-new", "reassignment-new"} {
				view := &transaction.Transaction{
					Nonce: uint64(i + 1), Value: big.NewInt(int64(i + 7)),
					SndAddr: sender, RcvAddr: route.receiver, GasPrice: 2, GasLimit: 19,
				}
				if route.relayed {
					// Short synthetic display labels, not usable signatures.
					view.RelayerAddr = relayer
					view.Signature, view.RelayerSignature = []byte{1}, []byte{2}
				}
				raw, marshalErr := mar.Marshal(view)
				require.NoError(t, marshalErr)
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), raw, 0600))
			}

			openReader := func(self uint32, names ...string) *apiTransactionProcessor {
				store := genericMocks.NewChainStorerMock(0)
				for _, name := range names {
					raw, readErr := os.ReadFile(filepath.Join(dir, name))
					require.NoError(t, readErr)
					require.NoError(t, store.Transactions.Put([]byte(name), raw))
				}
				args := createMockArgAPITransactionProcessor()
				args.Marshalizer, args.AddressPubKeyConverter = mar, converter
				args.StorageService = store
				args.HistoryRepository = &dbmock.HistoryRepositoryStub{IsEnabledCalled: func() bool { return false }}
				args.ShardCoordinator = &mock.ShardCoordinatorMock{
					SelfShardId: self,
					ComputeIdCalled: func(address []byte) uint32 {
						if bytes.Equal(address, cross) {
							return 2
						}
						return 1
					},
				}
				processor, openErr := NewAPITransactionProcessor(args)
				require.NoError(t, openErr)
				return processor
			}

			read := func(processor *apiTransactionProcessor, phase, name string, nonce uint64, self uint32) *transaction.ApiTransactionResult {
				result, readErr := processor.GetTransaction(hex.EncodeToString([]byte(name)), false)
				require.NoError(t, readErr)
				require.NotNil(t, result)
				require.Equal(t, nonce, result.Nonce)
				require.Equal(t, big.NewInt(int64(nonce+6)).String(), result.Value)
				require.Equal(t, converter.SilentEncode(sender, nil), result.Sender)
				require.Equal(t, converter.SilentEncode(route.receiver, nil), result.Receiver)
				require.Equal(t, uint64(19), result.GasLimit)
				require.Equal(t, uint64(2), result.GasPrice)
				require.Equal(t, route.relayed, result.IsRelayed)
				if route.relayed {
					require.Equal(t, converter.SilentEncode(relayer, nil), result.RelayerAddress)
					require.Equal(t, "02", result.RelayerSignature)
				}
				expected := transaction.TxStatusPending
				if self == route.destination {
					expected = transaction.TxStatusSuccess
				}
				require.Equal(t, expected, result.Status)
				encoded, encodeErr := json.Marshal(result)
				require.NoError(t, encodeErr)
				t.Logf("ORDINARY_RECOVERY_DISPLAY %s %s %x", route.name, phase, sha256.Sum256(encoded))
				return result
			}

			before := openReader(1, "retained")
			first := read(before, "before-restart", "retained", 1, 1)
			restarted := openReader(1, "retained", "restart-new")
			require.Equal(t, first, read(restarted, "restart-retained", "retained", 1, 1))
			read(restarted, "restart-new", "restart-new", 2, 1)
			require.Equal(t, first, read(restarted, "before-reassignment", "retained", 1, 1))
			reassigned := openReader(2, "retained", "restart-new", "reassignment-new")
			previous := read(reassigned, "reassignment-retained", "retained", 1, 2)
			// Storage-only status is local to the observing shard; no other
			// retained display field may vary across the modeled reassignment.
			first.Status = previous.Status
			require.Equal(t, first, previous)
			read(reassigned, "reassignment-new", "reassignment-new", 3, 2)
		})
	}
}
