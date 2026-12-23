package processing

import (
	"bytes"
	"context"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	blockFactory "github.com/multiversx/mx-chain-go/factory/block"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/headerCheck"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Ordinary account data only. The two results are carried together by a
// later header rather than by their own origin headers. The metadata fixture
// exercises local persisted result selection, including a cold storage reopen;
// it is not a protected LEG, consensus, deployment or admission fixture.
func TestQualF3SP222OrdinarySettledCarrierColdRead(t *testing.T) {
	const shard = uint32(1)
	chainID := []byte("ordinary-carrier")
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	nonceConverter := converter.NewBigEndianConverter()
	accounts := nativeHistoryTestAccounts(t, mar, hash)
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	root := func(value string) []byte {
		t.Helper()
		address := bytes.Repeat([]byte{0x35}, 32)
		account, err := accounts.LoadAccount(address)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary fixture"), []byte(value)))
		require.NoError(t, accounts.SaveAccount(account))
		r, err := accounts.Commit()
		require.NoError(t, err)
		return r
	}

	encode := func(value interface{}) []byte {
		t.Helper()
		raw, err := mar.Marshal(value)
		require.NoError(t, err)
		return raw
	}
	first := &block.HeaderV3{ShardID: shard, Nonce: 1, Round: 1, ChainID: chainID,
		RandSeed: []byte{2}, PrevRandSeed: []byte{1}, SoftwareVersion: []byte("fixture"),
		LastExecutionResult: &block.ExecutionResultInfo{}}
	firstRaw := encode(first)
	firstHash := hash.Compute(string(firstRaw))
	firstResult := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: firstHash, HeaderNonce: 1, HeaderRound: 1, RootHash: root("first")}}

	second := &block.HeaderV3{ShardID: shard, Nonce: 2, Round: 2, ChainID: chainID,
		PrevHash: firstHash, RandSeed: []byte{3}, PrevRandSeed: first.GetRandSeed(), SoftwareVersion: []byte("fixture"),
		LastExecutionResult: &block.ExecutionResultInfo{}}
	secondHash := hash.Compute(string(encode(second)))
	secondResult := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: secondHash, HeaderNonce: 2, HeaderRound: 2, RootHash: root("second")}}
	carrier := &block.HeaderV3{ShardID: shard, Nonce: 3, Round: 3, ChainID: chainID,
		PrevHash: secondHash, RandSeed: []byte{4}, PrevRandSeed: second.GetRandSeed(), SoftwareVersion: []byte("fixture"),
		LastExecutionResult: &block.ExecutionResultInfo{NotarizedInRound: 3, ExecutionResult: secondResult.BaseExecutionResult}}
	require.NoError(t, carrier.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{firstResult, secondResult}))
	carrierHash := hash.Compute(string(encode(carrier)))

	chain, err := blockchain.NewBlockChain(statusHandler.NewNilStatusHandler())
	require.NoError(t, err)
	chain.SetFinalBlockInfo(second.GetNonce(), secondHash, secondResult.GetRootHash())
	anchorNonce, anchorHash, anchorRoot := chain.GetFinalBlockInfo()
	anchor := holders.NewBlockInfo(anchorHash, anchorNonce, anchorRoot)
	validator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{Hasher: hash, Marshalizer: mar, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub()})
	require.NoError(t, err)
	versions, err := blockFactory.NewHeaderVersionHandler([]config.VersionByEpochs{{StartEpoch: 0, Version: "*"}}, "fixture")
	require.NoError(t, err)
	integrity, err := headerCheck.NewHeaderIntegrityVerifier(chainID, versions)
	require.NoError(t, err)

	dir := t.TempDir()
	open := func() *dataRetriever.ChainStorer {
		t.Helper()
		store := dataRetriever.NewChainStorer()
		for _, unit := range []dataRetriever.UnitType{dataRetriever.GetHeadersDataUnit(shard), dataRetriever.GetHdrNonceHashDataUnit(shard), dataRetriever.ExecutionResultsUnit} {
			s, _ := qualEvidenceNativeStorer(t, dir, unit, 0)
			store.AddStorer(unit, s)
		}
		return store
	}
	store := open()
	t.Cleanup(func() {
		if store != nil {
			require.NoError(t, store.CloseAll())
		}
	})
	for _, header := range []data.HeaderHandler{first, second, carrier} {
		raw := encode(header)
		digest := hash.Compute(string(raw))
		require.NoError(t, store.Put(dataRetriever.GetHeadersDataUnit(shard), digest, raw))
		require.NoError(t, store.Put(dataRetriever.GetHdrNonceHashDataUnit(shard), nonceConverter.ToByteSlice(header.GetNonce()), digest))
	}
	results, err := store.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	require.NoError(t, results.PutInEpoch(secondResult.GetHeaderHash(), encode(secondResult), 0))

	t.Run("origin before finalized anchor refuses without a result", func(t *testing.T) {
		h := &nativeAcceptedHistory{chain: chain, validator: validator, integrity: integrity, nonce: nonceConverter,
			shard: shard, chainID: chainID, maxBytes: qualEvidenceLimits().AggregateBytes,
			registrationSettledHead: func() (uint64, []byte) { return carrier.GetNonce(), carrierHash }}
		source := &drwaFinalityEvidence{storage: store, marshaller: mar, hasher: hash}
		startNonce, startHash, err := registrationFinalizedHistoryStart(h, anchor, hash.Size())
		require.NoError(t, err)
		got, err := source.readRegistrationFinalizedPath(context.Background(), h, first,
			carrierHash, encode(carrier), anchor, startNonce, startHash)
		require.Nil(t, got)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})

	readPath := func() (data.BaseExecutionResultHandler, error) {
		t.Helper()
		// This fixture's selected settled-header coordinates are fixed
		// ordinary metadata; production binds the actual native fork detector.
		h := &nativeAcceptedHistory{chain: chain, validator: validator, integrity: integrity, nonce: nonceConverter,
			shard: shard, chainID: chainID, maxBytes: qualEvidenceLimits().AggregateBytes,
			registrationSettledHead: func() (uint64, []byte) { return carrier.GetNonce(), carrierHash }}
		source := &drwaFinalityEvidence{storage: store, marshaller: mar, hasher: hash}
		startNonce, startHash, err := registrationFinalizedHistoryStart(h, anchor, hash.Size())
		require.NoError(t, err)
		require.Equal(t, carrierHash, startHash)
		require.Equal(t, carrier.GetNonce(), startNonce)
		return source.readRegistrationFinalizedPath(context.Background(), h, first, firstHash, firstRaw, anchor, startNonce, startHash)
	}
	readUnavailable := func() {
		t.Helper()
		got, err := readPath()
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.Nil(t, got)
	}
	// A settled carrier does not remove the need for the earlier native
	// writer's result. Availability must still agree after a cold reopen.
	readUnavailable()
	require.NoError(t, store.CloseAll())
	store = nil
	store = open()
	readUnavailable()
	results, err = store.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	require.NoError(t, results.PutInEpoch(firstResult.GetHeaderHash(), encode(firstResult), 0))
	read := func() {
		t.Helper()
		got, err := readPath()
		require.NoError(t, err)
		require.Equal(t, encode(firstResult), encode(got))
		source := &drwaFinalityEvidence{storage: store, marshaller: mar, hasher: hash}
		gotRaw, err := source.ExecutionResult(secondHash, 0)
		require.NoError(t, err)
		require.Equal(t, encode(secondResult), gotRaw)
	}
	read()
	require.NoError(t, store.CloseAll())
	store = nil
	store = open()
	read()
}
