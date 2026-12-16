//go:build drwa_op02_qualification

package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	blockFactory "github.com/multiversx/mx-chain-go/factory/block"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/headerCheck"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

func TestQualOP02ColdNativeReaderFromStoppedCopy(t *testing.T) {
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	chainID := []byte("op02-cold-fixture")
	root := hash.Compute("system genesis root")
	meta := &block.MetaBlock{Epoch: 0, Nonce: 0, Round: 1, RootHash: root,
		RandSeed: []byte{1}, ChainID: chainID}
	metaRaw, err := mar.Marshal(meta)
	require.NoError(t, err)
	metaHash := hash.Compute(string(metaRaw))
	domain, err := common.ComputeDRWANetworkDomain(chainID, metaHash, hash)
	require.NoError(t, err)
	identityRaw, err := mar.Marshal(&batch.Batch{Data: [][]byte{[]byte("DRWA/DEPLOYMENT-IDENTITY/v1"), chainID,
		binary.BigEndian.AppendUint32(nil, 0), metaRaw, metaHash, domain}})
	require.NoError(t, err)
	pin := sha256.Sum256(identityRaw)
	identity, err := drwa.DecodeDeploymentIdentity(identityRaw, pin[:], chainID, 0,
		drwa.DeploymentIdentityBounds{Bytes: 4096, ChainIDBytes: 64, HeaderBytes: 2048}, mar, hash)
	require.NoError(t, err)
	genesis := &block.Header{ShardID: 0, Nonce: 0, Round: 1,
		RootHash: hash.Compute("shard genesis root"), RandSeed: []byte{1}, ChainID: chainID}
	encode := func(header data.HeaderHandler) ([]byte, []byte) {
		raw, e := mar.Marshal(header)
		require.NoError(t, e)
		return hash.Compute(string(raw)), raw
	}
	genesisHash, genesisRaw := encode(genesis)
	breg := &block.HeaderV3{ShardID: 0, Nonce: 1, Round: 2, ChainID: chainID, SoftwareVersion: []byte("fixture"),
		PrevHash: genesisHash, PrevRandSeed: genesis.RandSeed, RandSeed: []byte{2},
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{
			HeaderHash: genesisHash, HeaderNonce: 0, HeaderRound: 1, HeaderEpoch: 0, RootHash: genesis.RootHash}}}
	bregHash, bregRaw := encode(breg)
	bregRoot := hash.Compute("committed B_reg root")
	s := &block.HeaderV3{ShardID: 0, Nonce: 2, Round: 3, ChainID: chainID, SoftwareVersion: []byte("fixture"),
		PrevHash: bregHash, PrevRandSeed: breg.RandSeed, RandSeed: []byte{3},
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{
			HeaderHash: bregHash, HeaderNonce: 1, HeaderRound: 2, HeaderEpoch: 0, RootHash: bregRoot}}}
	sHash, sRaw := encode(s)
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: bregHash, HeaderNonce: 1, HeaderRound: 2, HeaderEpoch: 0, RootHash: bregRoot}}
	resultRaw, err := mar.Marshal(result)
	require.NoError(t, err)
	copyRoot := t.TempDir()
	writeUnit := func(name string, records map[string][]byte) string {
		path := filepath.Join(copyRoot, name, "0")
		require.NoError(t, os.MkdirAll(path, 0700))
		writer, e := leveldb.OpenFile(path, nil)
		require.NoError(t, e)
		for key, raw := range records {
			require.NoError(t, writer.Put([]byte(key), raw, nil))
		}
		require.NoError(t, writer.Close())
		return path
	}
	headersPath := writeUnit("headers", map[string][]byte{
		string(genesisHash): genesisRaw, string(bregHash): bregRaw, string(sHash): sRaw})
	nonce := converter.NewBigEndianConverter()
	indexPath := writeUnit("header-nonce-index", map[string][]byte{
		string(nonce.ToByteSlice(0)): genesisHash, string(nonce.ToByteSlice(1)): bregHash,
		string(nonce.ToByteSlice(2)): sHash})
	resultsPath := writeUnit("results", map[string][]byte{string(bregHash): resultRaw})
	retentionPath := writeUnit("retention", map[string][]byte{finalityRetentionKey: []byte("[]")})
	headers, err := openOP02ColdStorer(copyRoot, map[uint32]string{0: headersPath})
	require.NoError(t, err)
	results, err := openOP02ColdStorer(copyRoot, map[uint32]string{0: resultsPath})
	require.NoError(t, err)
	index, err := openOP02ColdStorer(copyRoot, map[uint32]string{0: indexPath})
	require.NoError(t, err)
	retention, err := openOP02ColdStorer(copyRoot, map[uint32]string{0: retentionPath})
	require.NoError(t, err)
	store := dataRetriever.NewChainStorer()
	store.AddStorer(dataRetriever.GetHeadersDataUnit(0), headers)
	store.AddStorer(dataRetriever.GetHdrNonceHashDataUnit(0), index)
	store.AddStorer(dataRetriever.ExecutionResultsUnit, results)
	store.AddStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit, retention)
	t.Cleanup(func() { require.NoError(t, store.CloseAll()) })
	selection := op02ColdSelection{Shard: 0, ChainID: chainID, S: sHash, BReg: bregHash,
		Genesis: genesisHash, MaxReadBytes: 1 << 16}
	chosen, err := op02ColdSelectedHeaders(store, mar, hash, selection)
	require.NoError(t, err)
	validator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{
		Hasher: hash, Marshalizer: mar, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub()})
	require.NoError(t, err)
	versions, err := blockFactory.NewHeaderVersionHandler([]config.VersionByEpochs{{StartEpoch: 0, Version: "*"}}, "fixture")
	require.NoError(t, err)
	integrity, err := headerCheck.NewHeaderIntegrityVerifier(chainID, versions)
	require.NoError(t, err)
	args := op02ColdNativeArgs{Storage: store, Retention: retention, Headers: chosen,
		Selection: selection, Identity: identity, Marshaller: mar, Hasher: hash,
		Validator: validator, Integrity: integrity, Nonce: nonce,
		RecordBytes: 4096, RetentionBytes: 1 << 16,
		LocalActive: func(uint32, uint64) (bool, error) { return true, nil }}
	source, binding, err := op02ColdNativeSource(args)
	require.NoError(t, err)
	require.Equal(t, bregHash, binding.Predecessor)
	require.Equal(t, bregRoot, binding.Root)
	_, _, err = source.selectedNativeHistoryParent(source.history, binding)
	require.NoError(t, err, "selected native parent must be independently stored")
	_, _, err = source.selectedMetaPredecessorOneRead(binding)
	require.NoError(t, err, "one-read selected metachain replay must bind the copied history")
	actual, err := source.NativeSelectedMetaPredecessor(binding)
	require.NoError(t, err)
	require.Equal(t, metaHash, actual)
	// The original copy never becomes a writer, even while the product replay
	// derives the selected predecessor.
	require.ErrorIs(t, retention.Put([]byte(selectedMetaContextKey), []byte("forged")), errOP02ColdCopy)
	bad := args
	bad.Headers.ParentHash = bytes.Clone(sHash)
	_, _, err = op02ColdNativeSource(bad)
	require.ErrorIs(t, err, errOP02ColdCopy)
	bad = args
	bad.RetentionBytes = args.Selection.MaxReadBytes + 1
	_, _, err = op02ColdNativeSource(bad)
	require.ErrorIs(t, err, errOP02ColdCopy, "cold replay must keep the product retention cap")
}
