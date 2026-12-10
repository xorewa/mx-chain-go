package preprocess_test

import (
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/stretchr/testify/require"
)

// Ordinary, detached work-accounting comparison against a fresh pinned
// upstream run. The hashes identify labelled local bookkeeping specimens,
// not admitted transactions, paid work, protected results or block finality.
// No mixed protected block, network or runtime timing is qualified here.
func TestQualFresh19SP222OrdinaryCapacityTranscript(t *testing.T) {
	id := func(label string) []byte {
		h := sha256.Sum256([]byte(label))
		return h[:]
	}
	a, b, result := id("ordinary-a"), id("ordinary-b"), id("ordinary-result")
	body := &block.Body{MiniBlocks: []*block.MiniBlock{
		{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 0, TxHashes: [][]byte{a, b}},
		{Type: block.SmartContractResultBlock, SenderShardID: 0, ReceiverShardID: 0, TxHashes: [][]byte{result}},
	}}
	serializer := &marshal.GogoProtoMarshalizer{}
	wire, err := serializer.Marshal(body)
	require.NoError(t, err)
	require.NotEmpty(t, wire)
	var decoded block.Body
	require.NoError(t, serializer.Unmarshal(&decoded, wire))
	require.Equal(t, body, &decoded)

	// This is the existing upstream unit-test limit, not a selected tariff,
	// node setting or measured mixed-block capacity.
	capacity, err := preprocess.NewBlockSizeComputation(serializer,
		&mock.BlockSizeThrottlerStub{GetCurrentMaxSizeCalled: func() uint32 { return maxSizeInBytes }},
		maxSizeInBytes)
	require.NoError(t, err)
	gas, err := preprocess.NewGasComputation(&economicsmocks.EconomicsHandlerMock{},
		&testscommon.TxTypeHandlerMock{}, createEnableEpochsHandler())
	require.NoError(t, err)

	type observation struct {
		Miniblocks uint32
		WorkItems  uint32
		Provided   uint64
		Scheduled  uint64
		Combined   uint64
		Refunded   uint64
		Penalized  uint64
	}
	read := func() observation {
		return observation{capacity.NumMiniBlocks(), capacity.NumTxs(),
			gas.TotalGasProvided(), gas.TotalGasProvidedAsScheduled(),
			gas.TotalGasProvidedWithScheduled(), gas.TotalGasRefunded(), gas.TotalGasPenalized()}
	}
	var observations []observation
	// Ordinary first batch.
	capacity.AddNumMiniBlocks(1)
	capacity.AddNumTxs(len(decoded.MiniBlocks[0].TxHashes))
	gas.SetGasProvided(200, a)
	gas.SetGasProvided(300, b)
	gas.SetGasRefunded(15, b)
	require.Equal(t, observation{1, 2, 500, 0, 500, 15, 0}, read())
	observations = append(observations, read())

	// Ordinary additional bookkeeping for a distinct local result specimen.
	// Observe the existing nominal capacity predicate without modifying it.
	require.False(t, capacity.IsMaxBlockSizeReached(1, 1))
	require.False(t, capacity.IsMaxBlockSizeWithoutThrottleReached(1, 1))
	checkpoint := id("ordinary-local-checkpoint")
	gas.Reset(checkpoint)
	capacity.AddNumMiniBlocks(1)
	capacity.AddNumTxs(len(decoded.MiniBlocks[1].TxHashes))
	gas.SetGasProvidedAsScheduled(80, result)
	gas.SetGasRefunded(10, result)
	gas.SetGasPenalized(5, result)
	require.Equal(t, observation{2, 3, 500, 80, 580, 25, 5}, read())
	observations = append(observations, read())

	// Normal rollback accounting retains the earlier distinct batch.
	gas.RestoreGasSinceLastReset(checkpoint)
	capacity.DecNumMiniBlocks(1)
	capacity.DecNumTxs(len(decoded.MiniBlocks[1].TxHashes))
	require.Zero(t, gas.GasProvidedAsScheduled(result))
	require.Zero(t, gas.GasRefunded(result))
	require.Zero(t, gas.GasPenalized(result))
	require.EqualValues(t, 200, gas.GasProvided(a))
	require.EqualValues(t, 300, gas.GasProvided(b))
	require.EqualValues(t, 15, gas.GasRefunded(b))
	require.Equal(t, observations[0], read())
	observations = append(observations, read())

	transcript, err := json.Marshal(struct {
		Body         []byte
		Observations []observation
	}{wire, observations})
	require.NoError(t, err)
	t.Logf("ordinary-capacity-transcript=%s", transcript)
}
