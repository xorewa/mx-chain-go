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
	"github.com/stretchr/testify/require"
)

// Actual ordinary account roots, native headers, native writer records, and
// a local result-anchored storage reader. The metadata fixture deliberately
// supplies no admitted registration reference, LEG, proof or authority.
func TestQualF3SP222OrdinaryResultAnchoredHistoryAvailability(t *testing.T) {
	const shard = uint32(1)
	chainID := []byte("ordinary result anchor")
	mar, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	index := converter.NewBigEndianConverter()
	accounts := nativeHistoryTestAccounts(t, mar, h)
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	ordinaryRoot := func(value string) []byte {
		t.Helper()
		user, err := accounts.LoadAccount(bytes.Repeat([]byte{0x39}, 32))
		require.NoError(t, err)
		require.NoError(t, user.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary item"), []byte(value)))
		require.NoError(t, accounts.SaveAccount(user))
		root, err := accounts.Commit()
		require.NoError(t, err)
		return root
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
	firstHash := h.Compute(string(firstRaw))
	firstResult := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: firstHash, HeaderNonce: first.GetNonce(), HeaderRound: first.GetRound(), RootHash: ordinaryRoot("one")}}
	second := &block.HeaderV3{ShardID: shard, Nonce: 2, Round: 2, ChainID: chainID,
		PrevHash: firstHash, RandSeed: []byte{3}, PrevRandSeed: first.GetRandSeed(), SoftwareVersion: []byte("fixture"),
		LastExecutionResult: &block.ExecutionResultInfo{NotarizedInRound: 2, ExecutionResult: firstResult.BaseExecutionResult}}
	require.NoError(t, second.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{firstResult}))
	secondRaw := encode(second)
	secondHash := h.Compute(string(secondRaw))
	secondResult := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: secondHash, HeaderNonce: second.GetNonce(), HeaderRound: second.GetRound(), RootHash: ordinaryRoot("two")}}
	firstResultRaw, secondResultRaw := encode(firstResult), encode(secondResult)

	chain, err := blockchain.NewBlockChain(statusHandler.NewNilStatusHandler())
	require.NoError(t, err)
	chain.SetFinalBlockInfo(second.GetNonce(), secondHash, secondResult.GetRootHash())
	nonce, anchorHash, anchorRoot := chain.GetFinalBlockInfo()
	anchor := holders.NewBlockInfo(anchorHash, nonce, anchorRoot)
	validator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{Hasher: h, Marshalizer: mar, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub()})
	require.NoError(t, err)
	versions, err := blockFactory.NewHeaderVersionHandler([]config.VersionByEpochs{{StartEpoch: 0, Version: "*"}}, "fixture")
	require.NoError(t, err)
	integrity, err := headerCheck.NewHeaderIntegrityVerifier(chainID, versions)
	require.NoError(t, err)

	dir := t.TempDir()
	open := func() *dataRetriever.ChainStorer {
		t.Helper()
		s := dataRetriever.NewChainStorer()
		for _, unit := range []dataRetriever.UnitType{dataRetriever.GetHeadersDataUnit(shard), dataRetriever.GetHdrNonceHashDataUnit(shard), dataRetriever.ExecutionResultsUnit} {
			storer, _ := qualEvidenceNativeStorer(t, dir, unit, 0)
			s.AddStorer(unit, storer)
		}
		return s
	}
	store := open()
	t.Cleanup(func() {
		if store != nil {
			require.NoError(t, store.CloseAll())
		}
	})
	for _, header := range []data.HeaderHandler{first, second} {
		raw := encode(header)
		digest := h.Compute(string(raw))
		require.NoError(t, store.Put(dataRetriever.GetHeadersDataUnit(shard), digest, raw))
		require.NoError(t, store.Put(dataRetriever.GetHdrNonceHashDataUnit(shard), index.ToByteSlice(header.GetNonce()), digest))
	}
	writer, err := store.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	require.NoError(t, writer.PutInEpoch(firstHash, firstResultRaw, 0))

	exactLimit := len(firstRaw) + len(secondRaw) + len(firstResultRaw) + len(secondResultRaw) + 2*h.Size()
	history := func(limit int) *nativeAcceptedHistory {
		return &nativeAcceptedHistory{chain: chain, validator: validator, integrity: integrity, nonce: index,
			shard: shard, chainID: chainID, maxBytes: limit}
	}
	read := func(ctx context.Context, limit int) (data.BaseExecutionResultHandler, error) {
		t.Helper()
		local := history(limit)
		startNonce, startHash, err := registrationFinalizedHistoryStart(local, anchor, h.Size())
		require.NoError(t, err)
		require.Equal(t, nonce, startNonce)
		require.Equal(t, anchorHash, startHash)
		source := &drwaFinalityEvidence{storage: store, marshaller: mar, hasher: h}
		return source.readRegistrationFinalizedPath(ctx, local, first, firstHash, firstRaw, anchor, startNonce, startHash)
	}
	// Ordinary anchor result not yet in native writer, not a negative
	// operation claim. Subsequent actual publication permits the read.
	got, err := read(context.Background(), exactLimit)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, got)
	require.NoError(t, writer.PutInEpoch(secondHash, secondResultRaw, 0))

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	got, err = read(cancelled, exactLimit)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, got)
	got, err = read(context.Background(), h.Size())
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, got)
	got, err = read(context.Background(), exactLimit-1)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, got)
	readExact := func() {
		t.Helper()
		got, err := read(context.Background(), exactLimit)
		require.NoError(t, err)
		require.Equal(t, firstResultRaw, encode(got))
	}
	readExact()
	require.NoError(t, store.CloseAll())
	store = nil
	store = open()
	readExact()

	// Local ordinary coordinate availability; a native settled source
	// without a usable later head contributes no selected source.
	local := history(exactLimit)
	local.registrationSettledHead = func() (uint64, []byte) { return 0, nil }
	n, raw, err := registrationFinalizedHistoryStart(local, anchor, h.Size())
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Zero(t, n)
	require.Nil(t, raw)

	firstAnchor := holders.NewBlockInfo(firstHash, first.GetNonce(), firstResult.GetRootHash())
	require.NoError(t, verifyRegistrationSettledHead(second, second.GetNonce(), firstAnchor))
	// Two genuine ordinary header coordinates, one with no available
	// later-result summary from this metadata fixture.
	require.ErrorIs(t, verifyRegistrationSettledHead(first, second.GetNonce(), firstAnchor), drwa.ErrFinalityImport)
	require.ErrorIs(t, verifyRegistrationSettledHead(first, first.GetNonce(), firstAnchor), drwa.ErrFinalityImport)
}

// This ordinary result uses the exact original writer unit and epoch. The
// read is unavailable before the native writer and its record are locally
// available, or when the requested result does not fit the ordinary limit.
// No registration reference or protected result is constructed.
func TestQualF3SP222OrdinaryResultWriterAvailability(t *testing.T) {
	const shard, epoch = uint32(1), uint32(3)
	mar, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	accounts := nativeHistoryTestAccounts(t, mar, h)
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	account, err := accounts.LoadAccount(bytes.Repeat([]byte{0x3b}, 32))
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary key"), []byte("value")))
	require.NoError(t, accounts.SaveAccount(account))
	root, err := accounts.Commit()
	require.NoError(t, err)
	header := &block.HeaderV3{ShardID: shard, Epoch: epoch, Nonce: 8, Round: 13,
		ChainID: []byte("ordinary writer presence"), LastExecutionResult: &block.ExecutionResultInfo{}}
	headerRaw, err := mar.Marshal(header)
	require.NoError(t, err)
	key := h.Compute(string(headerRaw))
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: key, HeaderEpoch: epoch, HeaderNonce: header.GetNonce(), HeaderRound: header.GetRound(), RootHash: root}}
	raw, err := mar.Marshal(result)
	require.NoError(t, err)
	record := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.ExecutionResultsUnit, Shard: shard,
		Epoch: epoch, Hash: key, Record: raw}
	source := &drwaFinalityEvidence{retention: &drwaFinalityEvidenceRetention{maxBytes: len(raw)}}
	requireUnavailable := func() {
		t.Helper()
		got, err := source.readRegistrationApplicationWriterResult(record)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.Nil(t, got)
	}
	requireUnavailable()
	store := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, store.CloseAll()) })
	source.storage = store
	requireUnavailable()
	writer, _ := qualEvidenceNativeStorer(t, t.TempDir(), dataRetriever.ExecutionResultsUnit, epoch)
	store.AddStorer(dataRetriever.ExecutionResultsUnit, writer)
	requireUnavailable()
	require.NoError(t, writer.PutInEpoch(key, raw, epoch))
	source.retention.maxBytes = len(raw) - 1
	requireUnavailable()
	source.retention.maxBytes = len(raw)
	got, err := source.readRegistrationApplicationWriterResult(record)
	require.NoError(t, err)
	require.Equal(t, raw, got)
}
