package esdtSupply

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// A failed read of either an instance or its aggregate collection must not
// publish a partially computed supply or advance the processed block marker.
func TestQualF4StdSupplyReadFailureKeepsPreviousReport(t *testing.T) {
	const token = "COLLECTION-abcdef"
	failure := errors.New("ordinary supply storage unavailable")
	for _, failedKey := range []string{token + "-02", token} {
		t.Run(failedKey, func(t *testing.T) {
			codec := marshallerMock.MarshalizerMock{}
			previous := &SupplyESDT{Supply: big.NewInt(27), Minted: big.NewInt(30), Burned: big.NewInt(3)}
			raw, err := codec.Marshal(previous)
			require.NoError(t, err)
			nonce, err := codec.Marshal(&ProcessedBlockNonce{Nonce: 4})
			require.NoError(t, err)
			stored := map[string][]byte{token: raw, token + "-02": raw, processedBlockKey: nonce}
			processor := newLogsProcessor(codec, &storageStubs.StorerStub{
				GetCalled: func(key []byte) ([]byte, error) {
					if string(key) == failedKey {
						return nil, failure
					}
					return stored[string(key)], nil
				},
				PutCalled: func(key, _ []byte) error {
					t.Fatalf("read failure must not persist %s", key)
					return nil
				},
			})
			logs := map[string]data.LogDataHandler{"tx": &transaction.LogData{Log: &transaction.Log{Events: []*transaction.Event{{
				Identifier: []byte(core.BuiltInFunctionESDTNFTAddQuantity),
				Topics:     [][]byte{[]byte(token), {2}, {5}},
			}}}}}
			require.ErrorIs(t, processor.processLogs(5, logs, false), failure)
			require.Equal(t, nonce, stored[processedBlockKey])
			require.Equal(t, raw, stored[token])
			require.Equal(t, raw, stored[token+"-02"])
		})
	}
}

// An ordinary fungible mint is reflected exactly after the storage service
// accepts the supply. A failed report write does not advance the block marker.
func TestQualF4StdSupplyWriteFailureKeepsBlockMarker(t *testing.T) {
	const token = "SAMPLE-abcdef"
	failure := errors.New("ordinary supply write unavailable")
	codec := marshallerMock.MarshalizerMock{}
	oldSupply, err := codec.Marshal(&SupplyESDT{Supply: big.NewInt(30), Minted: big.NewInt(40), Burned: big.NewInt(10)})
	require.NoError(t, err)
	oldMarker, err := codec.Marshal(&ProcessedBlockNonce{Nonce: 4})
	require.NoError(t, err)
	stored := map[string][]byte{token: oldSupply, processedBlockKey: oldMarker}
	calls := 0
	processor := newLogsProcessor(codec, &storageStubs.StorerStub{
		GetCalled: func(key []byte) ([]byte, error) {
			value, ok := stored[string(key)]
			if !ok {
				return nil, storage.ErrKeyNotFound
			}
			return value, nil
		},
		PutCalled: func(key, value []byte) error {
			calls++
			require.Equal(t, token, string(key))
			var report SupplyESDT
			require.NoError(t, codec.Unmarshal(&report, value))
			require.Equal(t, big.NewInt(37), report.Supply)
			require.Equal(t, big.NewInt(47), report.Minted)
			require.Equal(t, big.NewInt(10), report.Burned)
			return failure
		},
	})
	logs := map[string]data.LogDataHandler{"tx": &transaction.LogData{Log: &transaction.Log{Events: []*transaction.Event{{
		Identifier: []byte(core.BuiltInFunctionESDTLocalMint),
		Topics:     [][]byte{[]byte(token), nil, {7}},
	}}}}}
	require.ErrorIs(t, processor.processLogs(5, logs, false), failure)
	require.Equal(t, 1, calls)
	require.Equal(t, oldMarker, stored[processedBlockKey])
	require.Equal(t, oldSupply, stored[token])
}
