package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestQualX60R53NativeCheckpointClaimsRefuseMalformedPinnedPair(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	service := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
	pins, err := OpenDRWAFinalityEvidenceRetention(service, t.TempDir(), qualEvidenceDBConfig(), hasher.Size(),
		config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 65_536}, true)
	require.NoError(t, err)
	headerRaw, err := mar.Marshal(&block.HeaderV3{ShardID: 0, Epoch: 7, Nonce: 9, Round: 11,
		LastExecutionResult: &block.ExecutionResultInfo{}})
	require.NoError(t, err)
	hash := hasher.Compute(string(headerRaw))
	resultRaw, err := mar.Marshal(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderNonce: 9, HeaderRound: 11, HeaderEpoch: 7, RootHash: hasher.Compute("native result root"),
	}})
	require.NoError(t, err)
	consumer := hasher.Compute("named checkpoint class")
	_, err = pins.RetainProtectedCheckpoint(mar, hasher, 0, headerRaw, resultRaw, consumer)
	require.NoError(t, err)
	claims, err := pins.NativeProtectedCheckpointClaims(mar, hasher, 0)
	require.NoError(t, err)
	require.Len(t, claims, 1)
	require.Equal(t, hasher.Compute("native result root"), claims[0].Root)
	before, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)

	var absent *DRWAFinalityEvidenceRetention
	_, err = absent.NativeProtectedCheckpointClaims(mar, hasher, 0)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	fault := errors.New("retention writer uncertain")
	pins.mut.Lock()
	pins.failure = fault
	pins.mut.Unlock()
	_, err = pins.NativeProtectedCheckpointClaims(mar, hasher, 0)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	pins.mut.Lock()
	pins.failure = nil
	pins.mut.Unlock()

	original := append([]finalityEvidencePin(nil), pins.entries...)
	headerAt, found := pins.position(dataRetriever.BlockHeaderUnit, hash)
	require.True(t, found)
	resultAt, found := pins.position(dataRetriever.ExecutionResultsUnit, hash)
	require.True(t, found)
	for _, tc := range []struct {
		name   string
		change func([]finalityEvidencePin) []finalityEvidencePin
	}{
		{"wrong native header unit", func(entries []finalityEvidencePin) []finalityEvidencePin {
			entries[headerAt].Unit = dataRetriever.MetaBlockUnit
			return entries
		}},
		{"malformed native header bytes", func(entries []finalityEvidencePin) []finalityEvidencePin {
			entries[headerAt].Record = []byte{0xff}
			return entries
		}},
		{"missing paired native result", func(entries []finalityEvidencePin) []finalityEvidencePin {
			return append(entries[:resultAt], entries[resultAt+1:]...)
		}},
		{"malformed paired native result", func(entries []finalityEvidencePin) []finalityEvidencePin {
			entries[resultAt].Record = []byte{0xff}
			return entries
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pins.mut.Lock()
			pins.entries = tc.change(append([]finalityEvidencePin(nil), original...))
			pins.mut.Unlock()
			t.Cleanup(func() {
				pins.mut.Lock()
				pins.entries = original
				pins.mut.Unlock()
			})
			got, claimErr := pins.NativeProtectedCheckpointClaims(mar, hasher, 0)
			require.ErrorIs(t, claimErr, drwa.ErrFinalityImport)
			require.Nil(t, got)
			after, readErr := pins.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, readErr)
			require.Equal(t, before, after, "a rejected claim cannot change the durable journal")
		})
	}
}
