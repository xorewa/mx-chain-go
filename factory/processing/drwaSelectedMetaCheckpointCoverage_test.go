package processing

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// A completed checkpoint only extends a selected chain if its retained meta
// record is available, authentic, decodable and at the checkpoint nonce.
func TestY10SelectedMetaExtensionRequiresAuthenticatedRetainedHeader(t *testing.T) {
	c := newJChain(t, 73)
	c.extend(2, 0, 0)
	binding := c.target(1)
	parent := c.headers[len(c.headers)-1]
	genesisMeta, err := process.UnmarshalMetaHeader(c.mar, c.identity.Header())
	require.NoError(t, err)
	meta := &block.MetaBlock{Nonce: 2, Epoch: 0, RootHash: c.metaRoot, RandSeed: []byte{2}, ChainID: c.chainID}
	validRaw, err := c.mar.Marshal(meta)
	require.NoError(t, err)
	invalidRaw := []byte("SYNTHETIC undecodable retained meta header")
	for _, tc := range []struct {
		name   string
		hash   []byte
		raw    []byte
		nonce  uint64
		accept bool
	}{
		{"missing retained header", jHasher.Compute("missing meta header"), nil, 2, false},
		{"retained bytes do not match hash", jHasher.Compute("other meta header"), invalidRaw, 2, false},
		{"hash-authenticated bytes do not decode", jHasher.Compute(string(invalidRaw)), invalidRaw, 2, false},
		{"decoded header has another nonce", jHasher.Compute(string(validRaw)), validRaw, 3, false},
		{"matching selected checkpoint extends", jHasher.Compute(string(validRaw)), validRaw, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := c.selectedMetaSource()
			source.selectedMetaCheckpoints = selectedMetaCheckpointState{loaded: true,
				latest: &selectedMetaReplayCursor{Version: 1, Shard: binding.Shard,
					Genesis: bytes.Clone(binding.GenesisHash), Domain: bytes.Clone(binding.Domain),
					ShardNonce: 1, ShardHash: bytes.Clone(c.hashes[1]),
					MetaHash: bytes.Clone(tc.hash), MetaNonce: tc.nonce,
					Completed: make(map[string]map[string]bool)}}
			if tc.raw != nil {
				source.retention.entries = []finalityEvidencePin{{Unit: dataRetriever.MetaBlockUnit,
					Hash: bytes.Clone(tc.hash), Record: bytes.Clone(tc.raw)}}
			}
			extension, extensionErr := source.selectedMetaExtensionStart(binding, parent, genesisMeta, c.metaHash)
			require.NoError(t, extensionErr)
			if !tc.accept {
				require.Nil(t, extension, "untrusted checkpoint cannot replace replay from genesis")
				return
			}
			require.NotNil(t, extension)
			require.Equal(t, binding.Predecessor, extension.Target)
			require.Equal(t, tc.hash, extension.MetaHash)
			require.Equal(t, tc.nonce, extension.MetaNonce)
			require.Equal(t, tc.nonce, extension.metaHeader.GetNonce())
		})
	}
}

func TestY10SelectedMetaCheckpointStoreFaultsStayNodeLocal(t *testing.T) {
	c := newJChain(t, 75)
	source := c.selectedMetaSource()
	readFault := errors.New("SYNTHETIC selected checkpoint read failure")
	writeFault := errors.New("SYNTHETIC selected checkpoint write failure")
	reads, writes := 0, 0
	source.retention.store = &storageStubs.StorerStub{
		GetCalled: func(key []byte) ([]byte, error) {
			reads++
			require.Equal(t, []byte(selectedMetaCheckpointLatestKey), key)
			return nil, readFault
		},
		PutCalled: func(key, value []byte) error {
			writes++
			require.Equal(t, []byte(selectedMetaCheckpointLatestKey), key)
			require.NotEmpty(t, value)
			return writeFault
		},
	}
	loaded, err := source.readSelectedMetaCheckpoint(selectedMetaCheckpointLatestKey)
	require.ErrorIs(t, err, readFault)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Nil(t, loaded)
	require.Equal(t, 1, reads)
	cursor := &selectedMetaReplayCursor{Version: 1, Completed: make(map[string]map[string]bool)}
	err = source.writeSelectedMetaCheckpoint(selectedMetaCheckpointLatestKey, cursor)
	require.ErrorIs(t, err, writeFault)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Equal(t, 1, writes)

	source.retention.store = &storageStubs.StorerStub{GetCalled: func([]byte) ([]byte, error) {
		return []byte("SYNTHETIC corrupt checkpoint"), nil
	}}
	loaded, err = source.readSelectedMetaCheckpoint(selectedMetaCheckpointLatestKey)
	require.Error(t, err)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Nil(t, loaded)
}

func TestY10SelectedMetaCheckpointWriteFailuresDoNotPublishLatest(t *testing.T) {
	c := newJChain(t, 76)
	c.extend(1, 0, 0)
	_ = c.target(0) // final frontier includes the completed shard cursor
	cursor := &selectedMetaReplayCursor{Version: 1, ShardNonce: 1,
		Completed: make(map[string]map[string]bool)}
	fault := errors.New("SYNTHETIC checkpoint storage failure")
	for _, failKey := range []string{selectedMetaCheckpointFinalKey, selectedMetaCheckpointLatestKey} {
		t.Run(failKey, func(t *testing.T) {
			source := c.selectedMetaSource()
			source.selectedMetaCheckpoints.loaded = true
			var writes []string
			source.retention.store = &storageStubs.StorerStub{PutCalled: func(key, value []byte) error {
				writes = append(writes, string(key))
				require.NotEmpty(t, value)
				if string(key) == failKey {
					return fault
				}
				return nil
			}}
			err := source.keepSelectedMetaCheckpoint(cursor)
			require.ErrorIs(t, err, fault)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			require.Nil(t, source.selectedMetaCheckpoints.latest,
				"a failed latest write cannot publish an in-memory latest checkpoint")
			require.Equal(t, selectedMetaCheckpointFinalKey, writes[0])
			if failKey == selectedMetaCheckpointLatestKey {
				require.Equal(t, []string{selectedMetaCheckpointFinalKey, selectedMetaCheckpointLatestKey}, writes)
				require.NotNil(t, source.selectedMetaCheckpoints.final,
					"the final write succeeded before latest was attempted")
			} else {
				require.Len(t, writes, 1)
				require.Nil(t, source.selectedMetaCheckpoints.final)
			}
		})
	}
}

func TestY10OversizedSelectedMetaCheckpointStaysInMemory(t *testing.T) {
	c := newJChain(t, 74)
	source := c.selectedMetaSource()
	cursor := &selectedMetaReplayCursor{Version: 1, Completed: make(map[string]map[string]bool)}
	for i := 0; i < 100; i++ {
		meta := string(jHasher.Compute(fmt.Sprintf("meta %d", i)))
		mini := string(jHasher.Compute(fmt.Sprintf("miniblock %d", i)))
		cursor.Completed[meta] = map[string]bool{mini: true}
	}
	_, err := source.selectedMetaCheckpointDigest(cursor)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.NoError(t, source.writeSelectedMetaCheckpoint(selectedMetaCheckpointLatestKey, cursor),
		"an oversized completion is still usable in memory on this node")
	require.Empty(t, cursor.Digest)
	_, err = source.retention.store.Get([]byte(selectedMetaCheckpointLatestKey))
	require.ErrorIs(t, err, storage.ErrKeyNotFound, "an incomplete checkpoint must not survive restart")
}
