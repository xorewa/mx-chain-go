package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualR22OptionASelectedHistoryNativeReadControls(t *testing.T) {
	hasher, codec := blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{}
	accounts := integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	root, err := accounts.RootHash()
	require.NoError(t, err)
	journal := accounts.JournalLen()
	unchanged := func(t *testing.T) {
		t.Helper()
		after, err := accounts.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, accounts.JournalLen())
	}
	const shard uint32 = 0
	headerUnit := dataRetriever.GetHeadersDataUnit(shard)
	indexUnit := dataRetriever.GetHdrNonceHashDataUnit(shard)
	h := &nativeAcceptedHistory{shard: shard, nonce: converter.NewBigEndianConverter()}
	dir := t.TempDir()
	stores := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, stores.CloseAll()) })
	for _, unit := range []dataRetriever.UnitType{headerUnit, indexUnit} {
		writer, _ := qualEvidenceNativeStorer(t, dir, unit, 0)
		stores.AddStorer(unit, writer)
	}
	source := &drwaFinalityEvidence{storage: stores, hasher: hasher, marshaller: codec}
	header := &block.Header{Nonce: 3, Round: 4, Epoch: 1, ShardID: shard}
	raw, err := codec.Marshal(header)
	require.NoError(t, err)
	hash := hasher.Compute(string(raw))
	indexKey := h.nonce.ToByteSlice(header.Nonce)
	require.NoError(t, stores.Put(headerUnit, hash, raw))
	require.NoError(t, stores.Put(indexUnit, indexKey, hash))
	limit := len(raw) + len(hash) + 1

	refuse := func(t *testing.T, candidate []byte, allowance int) {
		t.Helper()
		left := allowance
		got, err := source.readCanonicalStoredHeader(h, candidate, &left, selectedHistoryD01)
		require.Equal(t, drwa.ErrFinalityImport, err)
		require.Nil(t, got)
		require.Equal(t, allowance, left)
		unchanged(t)
	}
	t.Run("candidate bytes exceed remaining allowance", func(t *testing.T) {
		refuse(t, hash, len(raw)+len(hash)-1)
	})
	t.Run("stored bytes must hash to the selected key", func(t *testing.T) {
		wrongKey := hasher.Compute("unrelated header")
		require.NoError(t, stores.Put(headerUnit, wrongKey, raw))
		refuse(t, wrongKey, limit)
	})
	t.Run("decoded header must belong to the scoped shard", func(t *testing.T) {
		other := *header
		other.ShardID++
		otherBytes, err := codec.Marshal(&other)
		require.NoError(t, err)
		otherHash := hasher.Compute(string(otherBytes))
		require.NoError(t, stores.Put(headerUnit, otherHash, otherBytes))
		refuse(t, otherHash, len(otherBytes)+len(otherHash))
	})
	t.Run("duplicate nonce field is not the canonical writer encoding", func(t *testing.T) {
		// Header.Nonce is protobuf field 1. The native decoder accepts
		// the redundant equal occurrence, but the writer never emits it.
		noncanonical := append(append([]byte{}, raw...), 0x08, byte(header.Nonce))
		var got block.Header
		require.NoError(t, codec.Unmarshal(&got, noncanonical))
		require.Equal(t, header, &got)
		digest := hasher.Compute(string(noncanonical))
		require.NoError(t, stores.Put(headerUnit, digest, noncanonical))
		require.NoError(t, stores.Put(indexUnit, indexKey, digest))
		defer func() { require.NoError(t, stores.Put(indexUnit, indexKey, hash)) }()
		refuse(t, digest, len(noncanonical)+len(digest))
	})
	t.Run("nonce index must select the same header", func(t *testing.T) {
		wrong := hasher.Compute("wrong index binding")
		require.NoError(t, stores.Put(indexUnit, indexKey, wrong))
		defer func() { require.NoError(t, stores.Put(indexUnit, indexKey, hash)) }()
		refuse(t, hash, limit)
		got, err := stores.Get(indexUnit, indexKey)
		require.NoError(t, err)
		require.Equal(t, wrong, got)
	})
	t.Run("native link mismatch is an ordinary D01 refusal", func(t *testing.T) {
		validator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{
			Hasher: hasher, Marshalizer: codec, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(),
		})
		require.NoError(t, err)
		child := &block.Header{Nonce: header.Nonce + 2, Round: header.Round + 1, PrevHash: hash}
		err = validator.IsHeaderConstructionValid(child, header)
		require.Equal(t, process.ErrWrongNonceInBlock, err)
		require.Equal(t, drwa.ErrFinalityImport, selectedHistoryD01.linkError(err))
		require.Same(t, process.ErrWrongNonceInBlock, selectedHistoryRaw.linkError(err))
		unchanged(t)
	})
	left := limit
	got, err := source.readCanonicalStoredHeader(h, hash, &left, selectedHistoryD01)
	require.NoError(t, err)
	require.Equal(t, header, got)
	require.Equal(t, 1, left)
	unchanged(t)
}

func TestQualR22OptionAAbsentNativeResultOwner(t *testing.T) {
	stores := dataRetriever.NewChainStorer()
	source := &drwaFinalityEvidence{storage: stores}
	hash := blake2b.NewBlake2b().Compute("selected writer")
	_, lookupErr := stores.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.ErrorIs(t, lookupErr, dataRetriever.ErrStorerNotFound)
	raw, err := source.RegistrationAckExecutionResult(hash, 2)
	// Lane I item 3: the unit lookup is this node's configuration, with
	// the exact lookup error kept as its cause.
	require.Contains(t, err.Error(), lookupErr.Error())
	require.ErrorIs(t, err, dataRetriever.ErrStorerNotFound)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Nil(t, raw)
	stores.AddStorer(dataRetriever.ExecutionResultsUnit, nil)
	for _, tc := range []struct {
		mode  selectedHistoryFaultMode
		cause error
	}{
		{selectedHistoryD01, vm.ErrDRWAExecution},
		{selectedHistoryRefusal, drwa.ErrFinalityImport},
	} {
		n, err := source.readSelectedNativeResult(hash, 2, nil, 4096, tc.mode)
		if tc.cause == vm.ErrDRWAExecution {
			// Lane I2 I1: the site's vm creator; node-local with the cause kept.
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		} else {
			require.Equal(t, tc.cause, err)
		}
		require.Zero(t, n)
	}
	raw, err = source.RegistrationAckExecutionResult(hash, 2)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Nil(t, raw)

	// An ordinary-only storer cannot stand in for the selected ACK epoch owner.
	dir := t.TempDir()
	writer, _ := qualEvidenceNativeStorer(t, dir, dataRetriever.ExecutionResultsUnit, 2)
	t.Cleanup(func() { require.NoError(t, writer.Close()) })
	stores.AddStorer(dataRetriever.ExecutionResultsUnit, &r24S04HistoryStorer{
		Storer: writer, fault: func([]byte, uint32) error { return nil },
	})
	want := []byte("ordinary native writer")
	require.NoError(t, writer.PutInEpoch(hash, want, 2))
	raw, err = source.RegistrationAckExecutionResult(hash, 2)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Nil(t, raw)
	raw, err = source.ExecutionResult(hash, 2)
	require.NoError(t, err)
	require.Equal(t, want, raw)
}
