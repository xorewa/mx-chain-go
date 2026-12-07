package processing

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Only ordinary native result data enters this fixture. It exercises the
// production writer-reading component against a persisted epoch record;
// it constructs no registration reference, settlement claim or authority.
func TestQualF3SP222OrdinaryWriterResultColdRead(t *testing.T) {
	const shard, epoch = uint32(1), uint32(3)
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	accounts := nativeHistoryTestAccounts(t, mar, hash)
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	account, err := accounts.LoadAccount(bytes.Repeat([]byte{0x37}, 32))
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary key"), []byte("ordinary value")))
	require.NoError(t, accounts.SaveAccount(account))
	root, err := accounts.Commit()
	require.NoError(t, err)

	header := &block.HeaderV3{ShardID: shard, Epoch: epoch, Nonce: 13, Round: 19,
		ChainID: []byte("ordinary writer fixture"), LastExecutionResult: &block.ExecutionResultInfo{}}
	headerRaw, err := mar.Marshal(header)
	require.NoError(t, err)
	headerHash := hash.Compute(string(headerRaw))
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: headerHash, HeaderEpoch: epoch, HeaderNonce: header.GetNonce(), HeaderRound: header.GetRound(),
		RootHash: root, GasUsed: 31}}
	raw, err := mar.Marshal(result)
	require.NoError(t, err)
	dir := t.TempDir()
	open := func() *dataRetriever.ChainStorer {
		t.Helper()
		store := dataRetriever.NewChainStorer()
		writer, _ := qualEvidenceNativeStorer(t, dir, dataRetriever.ExecutionResultsUnit, epoch)
		store.AddStorer(dataRetriever.ExecutionResultsUnit, writer)
		return store
	}
	store := open()
	t.Cleanup(func() {
		if store != nil {
			require.NoError(t, store.CloseAll())
		}
	})
	writer, err := store.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	// Same native writer unit, codec, digest and epoch operation as
	// baseProcessor.saveExecutionResult, with actual ordinary account data.
	require.NoError(t, writer.PutInEpoch(headerHash, raw, epoch))
	read := func() {
		t.Helper()
		source := &drwaFinalityEvidence{storage: store, retention: &drwaFinalityEvidenceRetention{maxBytes: qualEvidenceLimits().AggregateBytes}}
		record := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.ExecutionResultsUnit,
			Shard: shard, Epoch: epoch, Hash: headerHash, Record: raw}
		got, err := source.readRegistrationApplicationWriterResult(record)
		require.NoError(t, err)
		require.Equal(t, raw, got)
		decoded := &block.ExecutionResult{}
		require.NoError(t, mar.Unmarshal(decoded, got))
		require.Equal(t, result, decoded)
		got[0] ^= 1
		again, err := source.readRegistrationApplicationWriterResult(record)
		require.NoError(t, err)
		require.Equal(t, raw, again)
	}
	read()
	require.NoError(t, store.CloseAll())
	store = nil
	store = open()
	read()
}
