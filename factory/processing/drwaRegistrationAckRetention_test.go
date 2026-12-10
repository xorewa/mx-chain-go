package processing

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	storerMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/testscommon/storageManager"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

func TestRegistrationAckRetentionStorageContract(t *testing.T) {
	// Native header fixture only. Local metadata exercises the store contract;
	// it is not a proof, a real registration authorization or ACK evidence.
	hash := blake2b.NewBlake2b()
	mar := &marshal.GogoProtoMarshalizer{}
	root := t.TempDir()
	chain := dataRetriever.NewChainStorer()
	pins, err := openDRWAFinalityEvidenceRetention(chain, root, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	header := &block.HeaderV3{ShardID: 0, Epoch: 0, Nonce: 33, Round: 43, LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, err := mar.Marshal(header)
	require.NoError(t, err)
	record := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.BlockHeaderUnit, Shard: 0, Epoch: 0, Hash: hash.Compute(string(raw)), Record: raw}
	ref := drwa.RegistrationAckReferenceSnapshot{Consumer: hash.Compute("local storage fixture: consumer"), Token: []byte("local storage fixture"), Effect: hash.Compute("local storage fixture: effect"), Outcome: hash.Compute("local storage fixture: outcome")}
	ordinary := hash.Compute("ordinary retention fixture")
	require.NoError(t, pins.retain(record.Unit, record.Epoch, record.Hash, record.Record, ordinary))
	source := &drwaFinalityEvidence{retention: pins, hasher: hash, marshaller: mar}
	require.NoError(t, source.verifyRetainedWriterRecord(record.Unit, record.Shard, record.Epoch, record.Hash, record.Record))
	require.ErrorIs(t, source.RetainRegistrationAck(nil), drwa.ErrFinalityImport)
	require.ErrorIs(t, source.ReleaseRegistrationAck(nil), drwa.ErrFinalityImport)
	invalid := record
	invalid.Hash = nil
	require.ErrorIs(t, pins.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{record, invalid}), drwa.ErrFinalityImport)
	observed, err := pins.registrationAckReferences()
	require.NoError(t, err)
	require.Empty(t, observed)
	require.NoError(t, pins.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{record}))
	require.NoError(t, pins.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{record}))
	require.ErrorIs(t, pins.release(record.Unit, record.Hash, ref.Consumer), drwa.ErrFinalityImport)
	require.ErrorIs(t, pins.retain(record.Unit, record.Epoch, record.Hash, record.Record, ref.Consumer), drwa.ErrFinalityImport)
	require.ErrorIs(t, pins.releaseRegistrationAck(ref.Consumer, ordinary), drwa.ErrFinalityImport)
	wrongOwner := ref
	wrongOwner.Token = []byte("not the same storage owner")
	require.ErrorIs(t, pins.retainRegistrationAck(wrongOwner, []drwa.RegistrationAckRecordSnapshot{record}), drwa.ErrFinalityImport)
	require.NoError(t, chain.CloseAll())
	chain = dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, chain.CloseAll()) }()
	pins, err = openDRWAFinalityEvidenceRetention(chain, root, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), false)
	require.NoError(t, err)
	observed, err = pins.registrationAckReferences()
	require.NoError(t, err)
	require.Equal(t, []drwa.RegistrationAckReferenceSnapshot{ref}, observed)
	observed[0].Consumer[0] ^= 1
	observed, err = pins.registrationAckReferences()
	require.NoError(t, err)
	require.True(t, bytes.Equal(ref.Consumer, observed[0].Consumer))
	require.NoError(t, pins.release(record.Unit, record.Hash, ordinary))
	got, err := pins.read(record.Unit, record.Epoch, record.Hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	require.ErrorIs(t, pins.releaseRegistrationAck(ref.Consumer, ordinary), drwa.ErrFinalityImport)

	// Exercise the private durable storage primitive only, not the actual
	// settled completion caller. No finalized observation or proof is built.
	// The same native record is also owned by an unrelated storage reference.
	require.NoError(t, pins.retain(record.Unit, record.Epoch, record.Hash, record.Record, ordinary))
	require.NoError(t, pins.releaseRegistrationAck(ref.Consumer, ref.Outcome))
	observed, err = pins.registrationAckReferences()
	require.NoError(t, err)
	require.Empty(t, observed)
	got, err = pins.read(record.Unit, record.Epoch, record.Hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	require.ErrorIs(t, pins.releaseRegistrationAck(ref.Consumer, ref.Outcome), drwa.ErrFinalityImport)
	require.NoError(t, pins.release(record.Unit, record.Hash, ordinary))
}

// Native local storage control only: no authenticated registration selection
// is manufactured. Refusals must preserve an already populated native journal.
func TestRegistrationAckRetentionRefusesMissingSelectionAtomically(t *testing.T) {
	accounts := qualSP225GenesisStore(t)
	root, err := accounts.RootHash()
	require.NoError(t, err)
	require.NotEmpty(t, root)
	journal := accounts.JournalLen()
	require.Zero(t, journal)
	hash := blake2b.NewBlake2b()
	mar := &marshal.GogoProtoMarshalizer{}
	directory := t.TempDir()
	chain := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, chain.CloseAll()) })
	pins, err := openDRWAFinalityEvidenceRetention(chain, directory, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	header := &block.HeaderV3{ShardID: 0, Nonce: 33, Round: 43, LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{RootHash: root}}}
	raw, err := mar.Marshal(header)
	require.NoError(t, err)
	digest := hash.Compute(string(raw))
	ordinary := hash.Compute("ordinary retention fixture")
	require.NoError(t, pins.retain(dataRetriever.BlockHeaderUnit, 0, digest, raw, ordinary))
	before, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.NotEmpty(t, before)
	source := &drwaFinalityEvidence{retention: pins, hasher: hash, marshaller: mar}
	require.NoError(t, source.verifyRetainedWriterRecord(dataRetriever.BlockHeaderUnit, 0, 0, digest, raw))

	for _, tc := range []struct {
		name      string
		owner     *drwaFinalityEvidence
		selection *drwa.RegistrationAckRetainedSelection
	}{
		{name: "nil owner", selection: &drwa.RegistrationAckRetainedSelection{}},
		{name: "missing journal", owner: &drwaFinalityEvidence{}, selection: &drwa.RegistrationAckRetainedSelection{}},
		{name: "nil selection", owner: source},
		{name: "empty opaque selection", owner: source, selection: &drwa.RegistrationAckRetainedSelection{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, tc.owner.RetainRegistrationAck(tc.selection), drwa.ErrFinalityImport)
			after, err := pins.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			require.Equal(t, before, after)
			refs, err := source.RegistrationAckReferences()
			require.NoError(t, err)
			require.Empty(t, refs)
			retained, err := pins.read(dataRetriever.BlockHeaderUnit, 0, digest)
			require.NoError(t, err)
			require.Equal(t, raw, retained)
			currentRoot, err := accounts.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, currentRoot)
			require.Equal(t, journal, accounts.JournalLen())
		})
	}
}

func TestRegistrationAckNativeSourceNodeRestart(t *testing.T) {
	// Genuine native trie node bytes, not an authority or a canonical witness.
	hash := blake2b.NewBlake2b()
	mar := &marshal.GogoProtoMarshalizer{}
	tr, err := trie.NewTrie(&storageManager.StorageManagerStub{}, mar, hash, enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), 5)
	require.NoError(t, err)
	key, value := []byte("local-native-trie-key"), []byte("local-native-trie-value")
	require.NoError(t, tr.Update(key, value))
	nodes, retrieved, err := tr.GetProof(key)
	require.NoError(t, err)
	require.Equal(t, value, retrieved)
	root, err := tr.RootHash()
	require.NoError(t, err)
	valid, err := tr.VerifyProof(root, key, nodes)
	require.NoError(t, err)
	require.True(t, valid)
	require.Len(t, nodes, 1)
	rootDir := t.TempDir()
	chain := dataRetriever.NewChainStorer()
	pins, err := openDRWAFinalityEvidenceRetention(chain, rootDir, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	ref := drwa.RegistrationAckReferenceSnapshot{Consumer: hash.Compute("source retention storage fixture"), Token: []byte("fixture"), Effect: hash.Compute("fixture effect"), Outcome: hash.Compute("fixture outcome")}
	record := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.UserAccountsUnit, Hash: root, Record: nodes[0]}
	header := &block.HeaderV3{ShardID: 0, Epoch: 0, Nonce: 33, Round: 43, LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, err := mar.Marshal(header)
	require.NoError(t, err)
	sourceHeader := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.BlockHeaderUnit, Hash: hash.Compute(string(raw)), Record: raw}
	// The general-purpose native retention owner must not be extended.
	require.ErrorIs(t, pins.retain(record.Unit, record.Epoch, record.Hash, record.Record, ref.Consumer), drwa.ErrFinalityImport)
	require.NoError(t, pins.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{sourceHeader, record}))
	require.NoError(t, chain.CloseAll())
	chain = dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, chain.CloseAll()) }()
	pins, err = openDRWAFinalityEvidenceRetention(chain, rootDir, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), false)
	require.NoError(t, err)
	source := &drwaFinalityEvidence{retention: pins, hasher: hash, marshaller: mar}
	// Cold-reader storage fault only: the local ordinary trie fixture has
	// persisted exactly the native record and its retention metadata. Model
	// loss of that local metadata in an isolated copy of the storage read.
	// The production journal, node bytes and native ownership remain untouched.
	persisted, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	var snapshot []finalityEvidencePin
	require.NoError(t, json.Unmarshal(persisted, &snapshot))
	lost := false
	for i := range snapshot {
		if snapshot[i].Unit == dataRetriever.UserAccountsUnit {
			snapshot[i].Registration = nil
			lost = true
		}
	}
	require.True(t, lost)
	incomplete, err := json.Marshal(snapshot)
	require.NoError(t, err)
	unavailable := &storerMock.StorerStub{GetCalled: func([]byte) ([]byte, error) { return bytes.Clone(incomplete), nil }}
	cold, err := newDRWAFinalityEvidenceRetention(unavailable, pins.hashBytes, pins.maxEntries, pins.maxBytes, false)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, cold)
	unchanged, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, persisted, unchanged)
	stored, err := source.RegistrationAckSourceRecords(ref)
	require.NoError(t, err)
	require.Equal(t, []drwa.RegistrationAckRecordSnapshot{sourceHeader, record}, stored)
	nodesHeld, err := source.registrationAckPruningNodes(0)
	require.NoError(t, err)
	require.Contains(t, nodesHeld, string(root))
	require.Len(t, nodesHeld, 1)
	nodesHeld, err = source.registrationAckPruningNodes(1)
	require.NoError(t, err)
	require.Empty(t, nodesHeld)
	require.ErrorIs(t, pins.dismissRegistrationAckApplication(ref, hash.Compute("not retained")), drwa.ErrFinalityImport)
	_, err = (*drwaFinalityEvidence)(nil).RegistrationAckSourceRecords(ref)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	_, err = source.RegistrationAckSourceRecords(drwa.RegistrationAckReferenceSnapshot{})
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	other := ref
	other.Token = []byte("different storage owner")
	_, err = source.RegistrationAckSourceRecords(other)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	// Detached read; no generic or unrelated consumer can release the root.
	stored[1].Record[0] ^= 1
	stored, err = source.RegistrationAckSourceRecords(ref)
	require.NoError(t, err)
	require.Equal(t, nodes[0], stored[1].Record)
	require.ErrorIs(t, pins.release(record.Unit, record.Hash, ref.Consumer), drwa.ErrFinalityImport)
	require.ErrorIs(t, pins.releaseRegistrationAck(ref.Consumer, hash.Compute("nonmatching completion")), drwa.ErrFinalityImport)
	// Settlement associates the exact existing native result record with the
	// same reference; the storage owner must then refuse dismissal.
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: sourceHeader.Hash, HeaderNonce: header.Nonce,
		HeaderRound: header.Round, HeaderEpoch: header.Epoch, RootHash: root}}
	resultRaw, err := mar.Marshal(result)
	require.NoError(t, err)
	resultRecord := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.ExecutionResultsUnit, Hash: sourceHeader.Hash, Epoch: header.Epoch, Record: resultRaw}
	require.NoError(t, source.verifyRetainedWriterRecord(resultRecord.Unit, 0, resultRecord.Epoch, resultRecord.Hash, resultRecord.Record))
	require.NoError(t, pins.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{resultRecord}))
	require.ErrorIs(t, pins.dismissRegistrationAckApplication(ref, sourceHeader.Hash), drwa.ErrFinalityImport)
	// Storage primitive only: actual last-use is separately verified by the
	// original native consumer in the process package fixture.
	require.NoError(t, pins.releaseRegistrationAck(ref.Consumer, ref.Outcome))
	stored, err = source.RegistrationAckSourceRecords(ref)
	require.NoError(t, err)
	require.Empty(t, stored)
	nodesHeld, err = source.registrationAckPruningNodes(0)
	require.NoError(t, err)
	require.Empty(t, nodesHeld)
	// Local storage dismissal primitive; the actual tracker owns invocation.
	require.NoError(t, pins.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{sourceHeader, record}))
	require.NoError(t, pins.dismissRegistrationAckApplication(ref, sourceHeader.Hash))
	stored, err = source.RegistrationAckSourceRecords(ref)
	require.NoError(t, err)
	require.Empty(t, stored)
}
