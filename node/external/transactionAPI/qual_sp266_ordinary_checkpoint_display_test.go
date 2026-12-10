package transactionAPI

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dblookupext/disabled"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// TEST ONLY ordinary retained display specimen. The native history owner,
// configured checkpoint reader and epoch storage are real local components;
// headers, pool and payload are fixture inputs, not network history, trusted
// checkpoint admission, execution or a protected lifecycle observation.
func TestQualSP266OrdinaryCheckpointObservationModes(t *testing.T) {
	const epoch, shard = uint32(9), uint32(1)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	encode := func(v interface{}) []byte {
		t.Helper()
		raw, err := mar.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	record := &transaction.Transaction{
		Nonce: 16, Value: big.NewInt(7), SndAddr: bytes.Repeat([]byte{0x31}, 32),
		RcvAddr: bytes.Repeat([]byte{0x33}, 32), Data: []byte("ordinary checkpoint display"),
		GasPrice: 100, GasLimit: 800,
	}
	raw := encode(record)
	hash := hasher.Compute(string(raw))
	header := &block.Header{ShardID: shard, Epoch: epoch, Round: 100, Nonce: 25}
	headerHash := hasher.Compute(string(encode(header)))
	metaHash := hasher.Compute("TEST ONLY metachain checkpoint coordinate")
	shard0Hash := hasher.Compute("TEST ONLY other shard checkpoint coordinate")
	cfg := &config.Config{
		HardforkRoundExclusions: []config.HardforkRoundExclusionConfig{{StartRound: 101, EndRound: 110}},
		HardforkRecoveryCheckpoint: config.HardforkRecoveryCheckpointConfig{
			Enabled: true, Round: 100, Headers: []config.HardforkRecoveryHeaderConfig{
				{ShardID: 0, Hash: hex.EncodeToString(shard0Hash)},
				{ShardID: shard, Hash: hex.EncodeToString(headerHash)},
				{ShardID: core.MetachainShardId, Hash: hex.EncodeToString(metaHash)},
			},
		},
	}
	configured, err := common.NewConfiguredRoundExclusionHandler(cfg)
	require.NoError(t, err)
	require.False(t, common.IsHeaderExcluded(configured, header.Round, shard, headerHash))
	require.True(t, configured.HasExcludedRounds())

	store, history := qualOrdinaryNativeHistoryStore(t, t.TempDir(), epoch, shard, mar, hasher)
	t.Cleanup(func() { require.NoError(t, store.CloseAll()) })
	args := createMockArgAPITransactionProcessor()
	args.Marshalizer, args.StorageService, args.HistoryRepository = mar, store, history
	args.RoundExclusionHandler = configured
	args.ShardCoordinator = &testscommon.ShardsCoordinatorMock{NoShards: 2, CurrentShard: shard}
	args.AddressPubKeyConverter, err = pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	proc, err := NewAPITransactionProcessor(args)
	require.NoError(t, err)

	hashText := hex.EncodeToString(hash)
	args.DataPool.Transactions().AddData(hash, record, len(raw), "1")
	poolOnly, err := proc.GetTransaction(hashText, false)
	require.NoError(t, err)
	require.Equal(t, transaction.TxStatusPending, poolOnly.Status)
	require.Empty(t, poolOnly.BlockHash)
	require.Empty(t, poolOnly.MiniBlockHash)

	txStore, err := store.GetStorer(dataRetriever.TransactionUnit)
	require.NoError(t, err)
	require.NoError(t, txStore.PutInEpoch(hash, raw, epoch))
	mini := &block.MiniBlock{Type: block.TxBlock, SenderShardID: shard, ReceiverShardID: shard, TxHashes: [][]byte{hash}}
	require.NoError(t, history.RecordBlock(headerHash, header, &block.Body{MiniBlocks: []*block.MiniBlock{mini}}, nil, nil, nil, nil))
	persisted, err := proc.GetTransaction(hashText, false)
	require.NoError(t, err)
	require.Equal(t, header.Round, persisted.Round)
	require.Equal(t, header.Nonce, persisted.BlockNonce)
	require.Equal(t, epoch, persisted.Epoch)
	require.Equal(t, hex.EncodeToString(headerHash), persisted.BlockHash)
	require.Equal(t, hex.EncodeToString(hasher.Compute(string(encode(mini)))), persisted.MiniBlockHash)

	noIndex, err := disabled.NewNilHistoryRepository()
	require.NoError(t, err)
	args.HistoryRepository = noIndex
	noIndexProc, err := NewAPITransactionProcessor(args)
	require.NoError(t, err)
	ordinary, err := noIndexProc.GetTransaction(hashText, false)
	require.NoError(t, err)
	// History-disabled lookup does not claim checkpoint membership from
	// transaction bytes alone. This is an ordinary display, not canonical proof.
	require.Empty(t, ordinary.BlockHash)
	require.Empty(t, ordinary.MiniBlockHash)
	require.Zero(t, ordinary.Round)
	for _, view := range []*transaction.ApiTransactionResult{poolOnly, persisted, ordinary} {
		require.Equal(t, hashText, view.Hash)
		require.Equal(t, record.Nonce, view.Nonce)
		require.Equal(t, record.Value.String(), view.Value)
		require.Equal(t, record.Data, view.Data)
	}
	// SP2-65/80 receiving-interface carry: no observation source has been
	// supplied. Exercise the maintained public subject and presentation
	// owners with these actual native *ordinary read* DTOs. The TEST ONLY
	// clock supplies no assembly instant; none of the three local read
	// modes establishes a canonical observation, provenance or phase.
	want := fmt.Sprintf(`{"data":{"schemaVersion":"drwa-observation-v1","availability":"UNKNOWN","subject":{"recordRef":null,"effectRef":null,"contextRef":null,"transactionHash":%q,"originalTransactionHash":null,"originalBatchId":null,"originalBatchRef":null,"tokenId":null,"tokenNonce":null,"holderAddress":null,"beneficiaryAddress":null,"policyVersionRef":null,"policyEpoch":null},"observations":null,"reportedAtMs":null},"error":"","code":"successful"}`, hashText)
	for _, specimen := range []struct {
		name string
		view *transaction.ApiTransactionResult
	}{
		{"pool", poolOnly}, {"indexed", persisted}, {"index_disabled", ordinary},
	} {
		t.Run("public_limitation_"+specimen.name, func(t *testing.T) {
			calls := 0
			clock := func() (*time.Time, error) {
				calls++
				return nil, nil
			}
			subject, err := shared.ObservationSubjectFromPublicTransaction(specimen.view)
			require.NoError(t, err)
			presentation, err := shared.AssembleObservationPresentationV1(clock, shared.ObservationUnknown, subject, nil)
			require.NoError(t, err)
			require.Equal(t, 1, calls)
			wire, err := json.Marshal(presentation)
			require.NoError(t, err)
			require.Equal(t, want, string(wire))
			decoded, err := shared.DecodeObservationPresentationEnvelope(wire)
			require.NoError(t, err)
			require.Equal(t, shared.ObservationUnknown, decoded.Availability)
			require.Nil(t, decoded.Observations)
			require.Nil(t, decoded.ReportedAtMs)
		})
	}

	retained, err := txStore.GetFromEpoch(hash, epoch)
	require.NoError(t, err)
	require.Equal(t, raw, retained) // all three reads preserve the stored bytes
}
